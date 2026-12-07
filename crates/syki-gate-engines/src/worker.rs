use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use syki_filter_core::layer2_ort::{Layer2ExtractResult, PiiEngine, PiiEngineConfig};
use syki_gate_core::GateError;
use tokio::sync::{mpsc, oneshot};

pub const MAX_WORKER_INPUT_BYTES: usize = 32 * 1024 * 1024;

struct WorkerRequest {
    text: String,
    max_chars: Option<usize>,
    reply_tx: oneshot::Sender<Result<Layer2ExtractResult, GateError>>,
}

/// Non-blocking handle to a pool of dedicated synchronous ONNX Runtime worker threads.
/// Ensures `ort::Session::run` never executes on a `tokio` worker thread.
#[derive(Clone)]
pub struct PiiWorkerHandle {
    txs: Arc<Vec<mpsc::Sender<WorkerRequest>>>,
    next_idx: Arc<AtomicUsize>,
}

impl PiiWorkerHandle {
    /// Spawn a dedicated OS thread owning a single `PiiEngine` (`ort::Session`).
    pub fn spawn(config: PiiEngineConfig, queue_capacity: usize) -> Result<Self, GateError> {
        Self::spawn_pool(config, queue_capacity, 1)
    }

    /// R17: Spawn `worker_count` parallel ONNX Runtime worker threads.
    pub fn spawn_pool(
        config: PiiEngineConfig,
        queue_capacity: usize,
        worker_count: usize,
    ) -> Result<Self, GateError> {
        let cap = queue_capacity.max(1);
        let count = worker_count.clamp(1, 8);
        let mut txs = Vec::with_capacity(count);

        for idx in 0..count {
            let (tx, mut rx) = mpsc::channel::<WorkerRequest>(cap);
            let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<(), GateError>>(1);
            let cfg_clone = config.clone();

            std::thread::Builder::new()
                .name(format!("syki-ort-worker-{idx}"))
                .spawn(move || {
                    let mut engine = match PiiEngine::load(&cfg_clone) {
                        Ok(e) => {
                            let _ = init_tx.send(Ok(()));
                            e
                        }
                        Err(err) => {
                            let _ = init_tx.send(Err(GateError::Filter(err)));
                            return;
                        }
                    };

                    while let Some(req) = rx.blocking_recv() {
                        let res = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            engine.extract_spans_with_limit(&req.text, req.max_chars)
                        })) {
                            Ok(r) => r.map_err(GateError::Filter),
                            Err(_) => Err(GateError::Worker(
                                "ONNX worker panicked during inference".to_string(),
                            )),
                        };
                        let _ = req.reply_tx.send(res);
                    }
                })
                .map_err(|e| GateError::Worker(format!("spawn worker thread: {e}")))?;

            init_rx
                .recv()
                .map_err(|e| GateError::Worker(format!("worker init channel closed: {e}")))??;
            txs.push(tx);
        }

        Ok(Self {
            txs: Arc::new(txs),
            next_idx: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub async fn extract_spans(
        &self,
        text: String,
    ) -> Result<Vec<syki_filter_core::DetectedSpan>, GateError> {
        Ok(self.extract_spans_with_limit(text, None).await?.spans)
    }

    pub async fn extract_spans_with_limit(
        &self,
        text: String,
        max_chars: Option<usize>,
    ) -> Result<Layer2ExtractResult, GateError> {
        if text.len() > MAX_WORKER_INPUT_BYTES {
            return Err(GateError::FileTooLarge {
                size: text.len() as u64,
                limit: MAX_WORKER_INPUT_BYTES as u64,
            });
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let idx = self.next_idx.fetch_add(1, Ordering::Relaxed) % self.txs.len();
        self.txs[idx]
            .send(WorkerRequest {
                text,
                max_chars,
                reply_tx,
            })
            .await
            .map_err(|_| GateError::Worker("ONNX worker channel closed".to_string()))?;
        reply_rx
            .await
            .map_err(|_| GateError::Worker("ONNX worker dropped reply".to_string()))?
    }
}
