use syki_filter_core::layer2_ort::{Layer2ExtractResult, PiiEngine, PiiEngineConfig};
use syki_gate_core::GateError;
use tokio::sync::{mpsc, oneshot};

pub const MAX_WORKER_INPUT_BYTES: usize = 32 * 1024 * 1024;

struct WorkerRequest {
    text: String,
    max_chars: Option<usize>,
    reply_tx: oneshot::Sender<Result<Layer2ExtractResult, GateError>>,
}

/// Non-blocking handle to the dedicated synchronous ONNX Runtime worker thread.
/// Ensures `ort::Session::run` never executes on a `tokio` worker thread.
#[derive(Clone)]
pub struct PiiWorkerHandle {
    tx: mpsc::Sender<WorkerRequest>,
}

impl PiiWorkerHandle {
    /// Spawn a dedicated OS thread owning a single `PiiEngine` (`ort::Session`).
    /// Fails closed if the model/tokenizer/manifest cannot be loaded or fails SHA-256 verification.
    pub fn spawn(config: PiiEngineConfig, queue_capacity: usize) -> Result<Self, GateError> {
        let cap = queue_capacity.max(1);
        let (tx, mut rx) = mpsc::channel::<WorkerRequest>(cap);
        let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<(), GateError>>(1);

        std::thread::Builder::new()
            .name("syki-ort-worker".to_string())
            .spawn(move || {
                let mut engine = match PiiEngine::load(&config) {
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

        Ok(Self { tx })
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
        self.tx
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
