use crate::config::{
    HiddenRowsPolicy, Layer0Policy, MediaPolicy, OffloadTarget, SykiGateConfig, ThinkingPolicy,
    TruncationPolicy,
};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::convert::Infallible;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use syki_filter_core::layer0_secret::detect_layer0_spans;
use syki_filter_core::layer1_rules::{detect_layer1_spans, CompiledPatternRules};
use syki_filter_core::merge::merge_spans;
use syki_filter_core::normalize::NormalizedText;
use syki_filter_core::placeholder::PlaceholderFormat;
use syki_filter_core::{DetectedSpan, EnabledGroups, FilterPreset};
use syki_gate_core::attachment::{AttachmentExtractor, AttachmentPolicy};
use syki_gate_core::cache::SpanCache;
use syki_gate_core::ir::{GateAction, RouteTarget};
use syki_gate_core::sse_rehydrate::SseRehydrator;
use syki_gate_core::vault::{SessionMode, VaultStore};
use syki_gate_engines::extractors::SafeAttachmentExtractor;
use syki_gate_engines::worker::PiiWorkerHandle;
use syki_gate_wire::anthropic::{
    apply_lightweight_routing, decode_request_body_with_limit, derive_session_id,
    patch_outbound_request_with_policies, rehydrate_inbound_response, MaskMode, MediaHandling,
    ThinkingHandling, WireError,
};
use syki_gate_wire::anthropic_to_openai::{
    convert_anthropic_to_openai, convert_openai_to_anthropic_response,
    has_layer0_secret_in_request, is_pure_text_offload_eligible, normalize_local_error_response,
    OpenAiToAnthropicSse,
};
use tokio::sync::{broadcast, mpsc, Mutex as AsyncMutex};
use tokio_stream::wrappers::ReceiverStream;

const MAX_RECENT_EVENTS: usize = 20;

pub struct AppState {
    pub config: SykiGateConfig,
    pub bound_port: u16,
    pub session_token: String,
    pub worker: Option<PiiWorkerHandle>,
    pub vaults: AsyncMutex<VaultStore>,
    pub cache: Mutex<SpanCache>,
    pub dict_hash: [u8; 32],
    pub events_tx: broadcast::Sender<String>,
    pub recent_events: Mutex<VecDeque<Value>>,
    pub http_client: reqwest::Client,
    pub pattern_rules: CompiledPatternRules,
    pub last_proxy_at: AtomicU64,
    pub next_event_id: AtomicU64,
    pub previews: Mutex<VecDeque<(u64, String, String)>>,
}

impl AppState {
    pub fn new(
        config: SykiGateConfig,
        bound_port: u16,
        session_token: String,
        worker: Option<PiiWorkerHandle>,
    ) -> Arc<Self> {
        let custom_refs: Vec<(&str, &str, Vec<String>)> = config
            .custom_patterns
            .iter()
            .map(|c| (c.pattern.as_str(), c.category.as_str(), c.columns.clone()))
            .collect();
        let pattern_rules = CompiledPatternRules::compile(
            &custom_refs,
            config.exclude_terms.clone(),
            &config.exclude_patterns,
        )
        .unwrap_or_else(|e| {
            eprintln!("syki-gate pattern compile warning: {e}");
            CompiledPatternRules::default()
        });
        let dict_hash = compute_rules_hash(&config);
        let vaults = VaultStore::new(
            config.vault_max_sessions,
            Duration::from_secs(config.vault_idle_ttl_secs),
            PlaceholderFormat::default(),
        );
        let cache = SpanCache::new(config.cache_capacity);
        let (events_tx, _) = broadcast::channel(256);
        let http_client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .build()
            .expect("reqwest client");
        Arc::new(Self {
            config,
            bound_port,
            session_token,
            worker,
            vaults: AsyncMutex::new(vaults),
            cache: Mutex::new(cache),
            dict_hash,
            events_tx,
            recent_events: Mutex::new(VecDeque::with_capacity(MAX_RECENT_EVENTS)),
            http_client,
            pattern_rules,
            last_proxy_at: AtomicU64::new(0),
            next_event_id: AtomicU64::new(1),
            previews: Mutex::new(VecDeque::with_capacity(MAX_RECENT_EVENTS)),
        })
    }
}

fn compute_rules_hash(config: &SykiGateConfig) -> [u8; 32] {
    let payload = json!({
        "dict": &config.custom_dictionary,
        "exclude_terms": &config.exclude_terms,
        "exclude_patterns": &config.exclude_patterns,
        "custom_patterns": &config.custom_patterns,
    });
    let serialized = serde_json::to_vec(&payload).unwrap_or_default();
    *blake3::hash(&serialized).as_bytes()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn check_bearer(headers: &HeaderMap, expected_token: &str) -> bool {
    let Some(val) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(tok) = val.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(tok.trim(), expected_token)
}

fn is_valid_loopback_host(host: &str, bound_port: u16) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "127.0.0.1"
        || h == "localhost"
        || h == "[::1]"
        || h == "::1"
        || h == format!("127.0.0.1:{bound_port}")
        || h == format!("localhost:{bound_port}")
        || h == format!("[::1]:{bound_port}")
}

fn is_valid_loopback_origin(origin: &str, bound_port: u16) -> bool {
    let o = origin.trim().to_ascii_lowercase();
    o == "http://127.0.0.1"
        || o == "http://localhost"
        || o == "http://[::1]"
        || o == format!("http://127.0.0.1:{bound_port}")
        || o == format!("http://localhost:{bound_port}")
        || o == format!("http://[::1]:{bound_port}")
}

async fn host_origin_guard(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|h| is_valid_loopback_host(h, state.bound_port))
        .unwrap_or(false);

    if !host_ok {
        return (StatusCode::FORBIDDEN, "Forbidden: invalid Host header").into_response();
    }

    if let Some(origin_hdr) = req.headers().get(header::ORIGIN) {
        let origin_ok = origin_hdr
            .to_str()
            .ok()
            .map(|o| is_valid_loopback_origin(o, state.bound_port))
            .unwrap_or(false);
        if !origin_ok {
            return (StatusCode::FORBIDDEN, "Forbidden: invalid Origin header").into_response();
        }
    }

    next.run(req).await
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let body_limit = (state.config.max_request_bytes as usize).max(1024);
    Router::new()
        .route("/health", get(handle_health))
        .route("/mcp", post(handle_mcp))
        .route("/v1/events", get(handle_events))
        .route("/v1/events/recent", get(handle_events_recent))
        .route("/v1/events/{id}/preview", get(handle_event_preview))
        .route("/v1/mode", post(handle_set_mode))
        .route("/v1/messages", post(handle_anthropic_messages))
        .route("/v1/messages/count_tokens", post(handle_anthropic_count_tokens))
        .layer(DefaultBodyLimit::max(body_limit))
        .layer(middleware::from_fn_with_state(state.clone(), host_origin_guard))
        .with_state(state)
}

async fn handle_health(State(state): State<Arc<AppState>>) -> Json<Value> {
    let last_proxy = state.last_proxy_at.load(Ordering::Relaxed);
    Json(json!({
        "status": "ok",
        "layer2_ready": state.worker.is_some(),
        "preset": state.config.preset,
        "last_proxy_at": if last_proxy > 0 { json!(last_proxy) } else { Value::Null },
    }))
}

async fn handle_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !check_bearer(&headers, &state.session_token) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }

    let mut rx = state.events_tx.subscribe();
    let (tx, mpsc_rx) = mpsc::channel::<Result<Event, Infallible>>(64);
    tokio::spawn(async move {
        while let Ok(msg) = rx.recv().await {
            if tx.send(Ok(Event::default().data(msg))).await.is_err() {
                break;
            }
        }
    });

    Sse::new(ReceiverStream::new(mpsc_rx))
        .keep_alive(KeepAlive::default())
        .into_response()
}

#[derive(serde::Deserialize, Default)]
struct EventsQuery {
    source: Option<String>,
    session: Option<String>,
}

async fn handle_events_recent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Response {
    if !check_bearer(&headers, &state.session_token) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }

    let events: Vec<Value> = state
        .recent_events
        .lock()
        .map(|dq| {
            dq.iter()
                .filter(|ev| {
                    if let Some(ref src) = q.source {
                        if ev.get("source").and_then(|v| v.as_str()) != Some(src.as_str()) {
                            return false;
                        }
                    }
                    if let Some(ref sess) = q.session {
                        if ev.get("session_id").and_then(|v| v.as_str()) != Some(sess.as_str()) {
                            return false;
                        }
                    }
                    true
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    Json(json!({ "events": events })).into_response()
}

async fn handle_event_preview(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<u64>,
) -> Response {
    if !check_bearer(&headers, &state.session_token) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    if !state.config.enable_preview_api {
        return (StatusCode::NOT_FOUND, "Preview API is disabled").into_response();
    }
    let found = state
        .previews
        .lock()
        .ok()
        .and_then(|dq| dq.iter().find(|(eid, _, _)| *eid == id).cloned());
    match found {
        Some((eid, orig, masked)) => Json(json!({
            "id": eid,
            "original": orig,
            "masked": masked,
        }))
        .into_response(),
        None => (StatusCode::NOT_FOUND, "Preview not found").into_response(),
    }
}

fn emit_event(state: &AppState, tool: &str, hit_count: usize, categories: &[String]) {
    emit_event_meta(state, tool, hit_count, categories, None, None, false);
}

fn emit_event_meta(
    state: &AppState,
    tool: &str,
    hit_count: usize,
    categories: &[String],
    route_model: Option<&str>,
    blocked_reason: Option<&str>,
    local_only_locked: bool,
) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut obj = serde_json::Map::new();
    let eid = state.next_event_id.fetch_add(1, Ordering::Relaxed);
    let source = if tool.starts_with('/') { "proxy" } else { "mcp" };
    obj.insert("id".to_string(), json!(eid));
    obj.insert("ts".to_string(), json!(ts));
    obj.insert("source".to_string(), json!(source));
    obj.insert("tool".to_string(), json!(tool));
    obj.insert("hit_count".to_string(), json!(hit_count));
    obj.insert("categories".to_string(), json!(categories));
    if let Some(rm) = route_model {
        obj.insert("route_model".to_string(), json!(rm));
    }
    if let Some(br) = blocked_reason {
        obj.insert("blocked_reason".to_string(), json!(br));
    }
    if local_only_locked {
        obj.insert("local_only_locked".to_string(), json!(true));
    }
    let event_val = Value::Object(obj);
    if let Ok(mut q) = state.recent_events.lock() {
        q.push_front(event_val.clone());
        while q.len() > MAX_RECENT_EVENTS {
            q.pop_back();
        }
    }
    let _ = state.events_tx.send(event_val.to_string());
}

#[allow(clippy::too_many_arguments)]
fn emit_event_detailed(
    state: &AppState,
    tool: &str,
    hit_count: usize,
    categories: &[String],
    category_counts: &BTreeMap<String, usize>,
    tokens: &[String],
    span_positions: &[(usize, usize)],
    truncated: bool,
    session_id: Option<&str>,
    route_model: Option<&str>,
    blocked_reason: Option<&str>,
    local_only_locked: bool,
) -> u64 {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let spans_json: Vec<Value> = span_positions
        .iter()
        .map(|&(start, len)| json!({ "start": start, "len": len }))
        .collect();
    let mut obj = serde_json::Map::new();
    let eid = state.next_event_id.fetch_add(1, Ordering::Relaxed);
    let source = if tool.starts_with('/') { "proxy" } else { "mcp" };
    obj.insert("id".to_string(), json!(eid));
    obj.insert("ts".to_string(), json!(ts));
    obj.insert("source".to_string(), json!(source));
    obj.insert("tool".to_string(), json!(tool));
    if let Some(sid) = session_id {
        obj.insert("session_id".to_string(), json!(sid));
    }
    obj.insert("hit_count".to_string(), json!(hit_count));
    obj.insert("categories".to_string(), json!(categories));
    obj.insert("category_counts".to_string(), json!(category_counts));
    obj.insert("tokens".to_string(), json!(tokens));
    obj.insert("spans".to_string(), json!(spans_json));
    if truncated {
        obj.insert("truncated".to_string(), json!(true));
    }
    if let Some(rm) = route_model {
        obj.insert("route_model".to_string(), json!(rm));
    }
    if let Some(br) = blocked_reason {
        obj.insert("blocked_reason".to_string(), json!(br));
    }
    if local_only_locked {
        obj.insert("local_only_locked".to_string(), json!(true));
    }
    let event_val = Value::Object(obj);
    if let Ok(mut q) = state.recent_events.lock() {
        q.push_front(event_val.clone());
        while q.len() > MAX_RECENT_EVENTS {
            q.pop_back();
        }
    }
    let _ = state.events_tx.send(event_val.to_string());
    eid
}

fn preset_as_str(preset: FilterPreset) -> &'static str {
    match preset {
        FilterPreset::Minimal => "minimal",
        FilterPreset::Standard => "standard",
        FilterPreset::Strict => "strict",
    }
}

fn resolve_effective_mode(
    explicit_preset: Option<&Value>,
    session_mode: Option<SessionMode>,
    default_preset: FilterPreset,
) -> (Option<EnabledGroups>, &'static str) {
    if let Some(s) = explicit_preset.and_then(|v| v.as_str()) {
        let p = match s {
            "minimal" => FilterPreset::Minimal,
            "standard" => FilterPreset::Standard,
            "strict" => FilterPreset::Strict,
            _ => default_preset,
        };
        return (Some(EnabledGroups::from_preset(p)), preset_as_str(p));
    }
    match session_mode {
        Some(SessionMode::Minimal) => (Some(EnabledGroups::from_preset(FilterPreset::Minimal)), "minimal"),
        Some(SessionMode::Standard) => (Some(EnabledGroups::from_preset(FilterPreset::Standard)), "standard"),
        Some(SessionMode::Strict) => (Some(EnabledGroups::from_preset(FilterPreset::Strict)), "strict"),
        Some(SessionMode::BypassPii) => (None, "bypass_pii"),
        None => (
            Some(EnabledGroups::from_preset(default_preset)),
            preset_as_str(default_preset),
        ),
    }
}

async fn handle_set_mode(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !check_bearer(&headers, &state.session_token) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }

    let session_id = headers
        .get("X-Syki-Session")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string();

    let mode_raw = match body.get("mode").and_then(|v| v.as_str()) {
        Some(m) => m.trim(),
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Missing 'mode' field" })),
            )
                .into_response();
        }
    };

    let (new_mode, effective_str) = if mode_raw.eq_ignore_ascii_case("default")
        || mode_raw.eq_ignore_ascii_case("reset")
    {
        (None, preset_as_str(state.config.preset))
    } else if let Some(sm) = SessionMode::from_str_opt(mode_raw) {
        if sm == SessionMode::BypassPii && !state.config.allow_bypass_pii {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "bypass_pii mode is disabled (allow_bypass_pii = false)" })),
            )
                .into_response();
        }
        (Some(sm), sm.as_str())
    } else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Invalid mode. Expected: strict, standard, minimal, bypass_pii, or default" })),
        )
            .into_response();
    };

    let local_locked = {
        let mut vaults = state.vaults.lock().await;
        let locked = vaults.is_session_local_only_locked(&session_id);
        vaults.get_or_create_mut(&session_id).set_mode(new_mode);
        locked
    };

    emit_mode_event(&state, "set_mode", effective_str, local_locked);

    Json(json!({
        "status": "ok",
        "session_id": session_id,
        "mode": effective_str,
        "layer0_enforced": true,
        "local_only_locked": local_locked,
    }))
    .into_response()
}

fn emit_mode_event(
    state: &AppState,
    tool: &str,
    mode: &str,
    local_only_locked: bool,
) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut obj = serde_json::Map::new();
    let eid = state.next_event_id.fetch_add(1, Ordering::Relaxed);
    let source = if tool.starts_with('/') { "proxy" } else { "mcp" };
    obj.insert("id".to_string(), json!(eid));
    obj.insert("ts".to_string(), json!(ts));
    obj.insert("source".to_string(), json!(source));
    obj.insert("tool".to_string(), json!(tool));
    obj.insert("hit_count".to_string(), json!(0));
    obj.insert("categories".to_string(), json!([]));
    obj.insert("mode".to_string(), json!(mode));
    if local_only_locked {
        obj.insert("local_only_locked".to_string(), json!(true));
    }
    let event_val = Value::Object(obj);
    if let Ok(mut q) = state.recent_events.lock() {
        q.push_front(event_val.clone());
        while q.len() > MAX_RECENT_EVENTS {
            q.pop_back();
        }
    }
    let _ = state.events_tx.send(event_val.to_string());
}

async fn detect_all_spans_with_meta(
    state: &AppState,
    text: &str,
    enabled: Option<EnabledGroups>,
) -> Result<(Vec<DetectedSpan>, bool), String> {
    if text.is_empty() {
        return Ok((Vec::new(), false));
    }
    if text.len() as u64 > state.config.max_text_bytes {
        return Err(format!(
            "PayloadTooLarge: text length {} exceeds max_text_bytes {}",
            text.len(),
            state.config.max_text_bytes
        ));
    }

    let norm = NormalizedText::new(text);
    if norm.text.is_empty() {
        return Ok((Vec::new(), false));
    }

    let Some(enabled) = enabled else {
        // BypassPii mode: skip Layer 1 & Layer 2, but ALWAYS enforce Layer 0 secret detection.
        let raw_spans = detect_layer0_spans(&norm.text);
        let mapped = norm.map_spans(raw_spans);
        let merged = merge_spans(text, mapped).map_err(|e| format!("Span merge error: {e}"))?;
        return Ok((merged, false));
    };

    let cache_key = {
        let mut c = state.cache.lock().map_err(|_| "cache mutex poisoned".to_string())?;
        let key = c.compute_key(text, enabled, &state.dict_hash);
        if let Some(hit) = c.get(&key) {
            return Ok((hit, false));
        }
        key
    };

    let mut all_spans = detect_layer0_spans(&norm.text);
    all_spans.extend(detect_layer1_spans(
        &norm.text,
        &state.config.custom_dictionary,
        enabled,
    ));
    all_spans.extend(state.pattern_rules.detect_custom(&norm.text));

    let mut truncated = false;
    if state.config.enable_layer2 && enabled.needs_layer2() {
        let worker = state
            .worker
            .as_ref()
            .ok_or_else(|| "Layer 2 ONNX engine unavailable (Fail-Closed)".to_string())?;
        let max_chars = (state.config.max_ner_chars > 0).then_some(state.config.max_ner_chars);
        let (eval_slice, is_trunc) = match max_chars {
            Some(limit) if limit > 0 => {
                if let Some((byte_idx, _)) = norm.text.char_indices().nth(limit) {
                    (&norm.text[..byte_idx], true)
                } else {
                    (norm.text.as_str(), false)
                }
            }
            _ => (norm.text.as_str(), false),
        };
        truncated = is_trunc;
        if truncated && state.config.on_truncated == TruncationPolicy::Block {
            return Err("PayloadTooLarge: NER input truncated (on_truncated=block)".to_string());
        }

        // R17: For large texts (>16 KB), split on newline boundaries (~8 KB chunks) so multiple
        // ORT workers can run in parallel and repeated chunks hit SpanCache.
        let l2_spans = if eval_slice.len() > 16_384 {
            let chunks = split_newline_chunks(eval_slice, 8_192);
            let mut combined = Vec::new();
            let mut futs = Vec::new();
            for (c_off, c_str) in chunks {
                let chunk_key_opt = state.cache.lock().ok().map(|mut c| {
                    let k = c.compute_l2_chunk_key(c_str);
                    let hit = c.get(&k);
                    (k, hit)
                });
                if let Some((_, Some(cached_spans))) = chunk_key_opt {
                    for mut sp in cached_spans {
                        sp.start += c_off;
                        sp.end += c_off;
                        combined.push(sp);
                    }
                    continue;
                }
                let chunk_key = chunk_key_opt.map(|(k, _)| k);
                let w = worker.clone();
                let chunk_owned = c_str.to_string();
                futs.push(async move {
                    let res = w.extract_spans_with_limit(chunk_owned, None).await?;
                    Ok::<_, syki_gate_core::GateError>((c_off, chunk_key, res.spans))
                });
            }
            if !futs.is_empty() {
                let results = futures_util::future::try_join_all(futs)
                    .await
                    .map_err(|e| format!("Layer 2 inference failed: {e}"))?;
                let mut cache_guard = state.cache.lock().ok();
                for (c_off, chunk_key, spans) in results {
                    if let (Some(ref mut c), Some(k)) = (cache_guard.as_deref_mut(), chunk_key) {
                        c.insert(k, spans.clone());
                    }
                    for mut sp in spans {
                        sp.start += c_off;
                        sp.end += c_off;
                        combined.push(sp);
                    }
                }
            }
            combined
        } else {
            let l2_res = worker
                .extract_spans_with_limit(eval_slice.to_string(), None)
                .await
                .map_err(|e| format!("Layer 2 inference failed: {e}"))?;
            l2_res.spans
        };

        for sp in l2_spans {
            if enabled.is_category_enabled(sp.category) {
                all_spans.push(sp);
            }
        }
    }

    let filtered_spans = state.pattern_rules.filter_excluded(&norm.text, all_spans);
    let mapped = norm.map_spans(filtered_spans);
    let merged = merge_spans(text, mapped).map_err(|e| format!("Span merge error: {e}"))?;

    if !truncated {
        if let Ok(mut c) = state.cache.lock() {
            c.insert(cache_key, merged.clone());
        }
    }
    Ok((merged, truncated))
}

fn split_newline_chunks(text: &str, target_bytes: usize) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < text.len() {
        let mut end = (start + target_bytes).min(text.len());
        while end < text.len() && !text.is_char_boundary(end) {
            end -= 1;
        }
        if end < text.len() {
            if let Some(nl) = text[start..end].rfind('\n') {
                if nl > target_bytes / 4 {
                    end = start + nl + 1;
                }
            }
        }
        if end <= start {
            end = text.len();
        }
        out.push((start, &text[start..end]));
        start = end;
    }
    out
}

async fn handle_mcp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    if !check_bearer(&headers, &state.session_token) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }

    let session_id = headers
        .get("X-Syki-Session")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string();

    if let Value::Array(items) = req {
        if items.is_empty() {
            return Json(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "Invalid Request: empty batch" }
            }))
            .into_response();
        }
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            if let Some(resp_obj) = handle_single_mcp(&state, &session_id, &item).await {
                out.push(resp_obj);
            }
        }
        if out.is_empty() {
            return StatusCode::ACCEPTED.into_response();
        }
        return Json(Value::Array(out)).into_response();
    }

    match handle_single_mcp(&state, &session_id, &req).await {
        Some(resp_obj) => Json(resp_obj).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

async fn handle_single_mcp(state: &AppState, session_id: &str, req: &Value) -> Option<Value> {
    let id = req.get("id").cloned();
    // Notification (no `id` or `id: null`): return None -> 202 Accepted
    if id.is_none() || id == Some(Value::Null) {
        return None;
    }
    let req_id = id.unwrap();
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");

    let result_json = match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "syki-gate", "version": env!("CARGO_PKG_VERSION") }
        })),
        "tools/list" => Ok(tools_list_payload()),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or(Value::Null);
            let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            dispatch_tool(state, session_id, name, args).await
        }
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

    Some(match result_json {
        Ok(res) => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": res
        }),
        Err((code, message)) => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": { "code": code, "message": message }
        }),
    })
}

fn tools_list_payload() -> Value {
    json!({
        "tools": [
            {
                "name": "gate_mask",
                "description": "Mask PII and secrets deterministically in a session-isolated vault.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "text": { "type": "string" },
                        "preset": { "type": "string", "enum": ["minimal", "standard", "strict"] }
                    },
                    "required": ["text"]
                }
            },
            {
                "name": "gate_unmask",
                "description": "Restore placeholders back to original values using the current session vault.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "text": { "type": "string" },
                        "strict": { "type": "boolean" }
                    },
                    "required": ["text"]
                }
            },
            {
                "name": "gate_scan",
                "description": "Scan text for PII/secrets and return counts and categories without masking.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "text": { "type": "string" },
                        "preset": { "type": "string", "enum": ["minimal", "standard", "strict"] }
                    },
                    "required": ["text"]
                }
            },
            {
                "name": "gate_safe_read",
                "description": "Safely read an allowed text or .xlsx file (visible sheets only) with automatic PII masking.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "mask": { "type": "boolean" },
                        "preset": { "type": "string", "enum": ["minimal", "standard", "strict"] }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "gate_set_mode",
                "description": "Switch the current session's PII protection mode (strict, standard, minimal, bypass_pii, or default) based on user intent. Layer 0 secret blocking and local-only lock always remain enforced.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "mode": {
                            "type": "string",
                            "enum": ["strict", "standard", "minimal", "bypass_pii", "default"]
                        }
                    },
                    "required": ["mode"]
                }
            }
        ]
    })
}

async fn dispatch_tool(
    state: &AppState,
    session_id: &str,
    name: &str,
    args: Value,
) -> Result<Value, (i32, String)> {
    match name {
        "gate_mask" => {
            let text = match args.get("text") {
                Some(Value::String(s)) => s.as_str(),
                Some(_) => return Err((-32602, "text must be a string".to_string())),
                None => return Err((-32602, "Missing 'text' argument".to_string())),
            };
            let session_mode = state.vaults.lock().await.session_mode(session_id);
            let (enabled, _) =
                resolve_effective_mode(args.get("preset"), session_mode, state.config.preset);
            let (spans, is_truncated) = detect_all_spans_with_meta(state, text, enabled)
                .await
                .map_err(|e| (-32000, e))?;

            let mask_res = {
                let mut vs = state.vaults.lock().await;
                vs.get_or_create_mut(session_id).apply_spans(text, &spans)
            };

            let mut cats = BTreeSet::new();
            let mut cat_counts: BTreeMap<String, usize> = BTreeMap::new();
            let mut span_positions = Vec::with_capacity(spans.len());
            for s in &spans {
                let p = s.event_category_name();
                cats.insert(p.clone());
                *cat_counts.entry(p).or_insert(0) += 1;
                span_positions.push((s.start, s.end.saturating_sub(s.start)));
            }
            let cat_vec: Vec<String> = cats.into_iter().collect();
            emit_event_detailed(
                state,
                "gate_mask",
                mask_res.hit_count,
                &cat_vec,
                &cat_counts,
                &[],
                &span_positions,
                is_truncated,
                Some(session_id),
                None,
                None,
                false,
            );

            let mut out = json!({
                "masked_text": mask_res.masked_text,
                "hit_count": mask_res.hit_count,
                "categories": cat_vec,
            });
            if is_truncated {
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("truncated".to_string(), json!(true));
                    obj.insert(
                        "warning".to_string(),
                        json!("NER input truncated at max_ner_chars; trailing text was not scanned by Layer 2"),
                    );
                }
            }
            Ok(json!({
                "content": [{ "type": "text", "text": out.to_string() }]
            }))
        }
        "gate_unmask" => {
            let text = match args.get("text") {
                Some(Value::String(s)) => s.as_str(),
                Some(_) => return Err((-32602, "text must be a string".to_string())),
                None => return Err((-32602, "Missing 'text' argument".to_string())),
            };
            let strict = args.get("strict").and_then(|v| v.as_bool()).unwrap_or(false);
            let unmask_res = {
                let mut vs = state.vaults.lock().await;
                vs.evict_expired();
                if vs.is_session_expired_or_evicted(session_id) {
                    emit_event_meta(
                        state,
                        "gate_unmask",
                        0,
                        &[],
                        None,
                        Some("session_expired"),
                        false,
                    );
                    return Err((-32004, "session expired".to_string()));
                }
                vs.get_or_create_mut(session_id).unmask(text, strict)
            };
            emit_event(state, "gate_unmask", unmask_res.restored_count, &[]);
            let out = json!({
                "restored_text": unmask_res.restored_text,
                "restored_count": unmask_res.restored_count,
                "missing_tokens": unmask_res.missing_tokens,
                "unused_tokens": unmask_res.unused_tokens,
            });
            Ok(json!({
                "content": [{ "type": "text", "text": out.to_string() }]
            }))
        }
        "gate_scan" => {
            let text = match args.get("text") {
                Some(Value::String(s)) => s.as_str(),
                Some(_) => return Err((-32602, "text must be a string".to_string())),
                None => return Err((-32602, "Missing 'text' argument".to_string())),
            };
            let session_mode = state.vaults.lock().await.session_mode(session_id);
            let (enabled, _) =
                resolve_effective_mode(args.get("preset"), session_mode, state.config.preset);
            let (spans, is_truncated) = detect_all_spans_with_meta(state, text, enabled)
                .await
                .map_err(|e| (-32000, e))?;

            let mut cats = BTreeSet::new();
            let mut cat_counts: BTreeMap<String, usize> = BTreeMap::new();
            let mut span_positions = Vec::with_capacity(spans.len());
            for s in &spans {
                let p = s.event_category_name();
                cats.insert(p.clone());
                *cat_counts.entry(p).or_insert(0) += 1;
                span_positions.push((s.start, s.end.saturating_sub(s.start)));
            }
            let cat_vec: Vec<String> = cats.into_iter().collect();
            emit_event_detailed(
                state,
                "gate_scan",
                spans.len(),
                &cat_vec,
                &cat_counts,
                &[],
                &span_positions,
                is_truncated,
                Some(session_id),
                None,
                None,
                false,
            );

            let span_meta: Vec<Value> = spans
                .iter()
                .map(|s| {
                    let cat_val = if s.category == syki_filter_core::Category::Custom {
                        s.custom_category
                            .as_deref()
                            .map(str::trim)
                            .filter(|c| !c.is_empty())
                            .map(|c| json!(c))
                            .unwrap_or_else(|| json!(s.category))
                    } else {
                        json!(s.category)
                    };
                    json!({
                        "start": s.start,
                        "end": s.end,
                        "category": cat_val,
                        "layer": s.layer as u8,
                        "irreversible": s.irreversible,
                        "score": s.score,
                    })
                })
                .collect();

            let mut out = json!({
                "hit_count": spans.len(),
                "categories": cat_vec,
                "spans": span_meta,
            });
            if is_truncated {
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("truncated".to_string(), json!(true));
                    obj.insert(
                        "warning".to_string(),
                        json!("NER input truncated at max_ner_chars; trailing text was not scanned by Layer 2"),
                    );
                }
            }
            Ok(json!({
                "content": [{ "type": "text", "text": out.to_string() }]
            }))
        }
        "gate_safe_read" => {
            let path_str = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or((-32602, "Missing 'path' argument".to_string()))?;
            if args.get("mask").and_then(|v| v.as_bool()) == Some(false) {
                return Err((
                    -32602,
                    "mask=false is disabled in gate_safe_read (Fail-Closed)".to_string(),
                ));
            }
            let session_mode = state.vaults.lock().await.session_mode(session_id);
            let (enabled, _) =
                resolve_effective_mode(args.get("preset"), session_mode, state.config.preset);

            let policy = AttachmentPolicy {
                allowed_roots: state.config.allowed_roots.clone(),
                max_text_bytes: state.config.max_text_bytes,
                max_xlsx_bytes: state.config.max_xlsx_bytes,
                allow_hidden_sheets: false,
                allow_hidden_rows: state.config.xlsx_hidden_rows == HiddenRowsPolicy::Include,
                reject_hardlinks: state.config.reject_hardlinks.unwrap_or(true),
            };

            let extractor = SafeAttachmentExtractor;
            let extracted = extractor
                .extract(Path::new(path_str), &policy)
                .map_err(|e| (-32000, format!("Safe read denied/failed: {e}")))?;

            let mut total_hits = 0usize;
            let mut any_truncated = false;
            let mut cats = BTreeSet::new();
            let mut cat_counts: BTreeMap<String, usize> = BTreeMap::new();
            let mut out_blocks = Vec::with_capacity(extracted.blocks.len());

            for block in extracted.blocks {
                let (spans, is_trunc) = detect_all_spans_with_meta(state, &block.content, enabled)
                    .await
                    .map_err(|e| (-32000, e))?;
                if is_trunc {
                    any_truncated = true;
                }
                for s in &spans {
                    let p = s.event_category_name();
                    cats.insert(p.clone());
                    *cat_counts.entry(p).or_insert(0) += 1;
                }
                let masked = {
                    let mut vs = state.vaults.lock().await;
                    vs.get_or_create_mut(session_id)
                        .apply_spans(&block.content, &spans)
                };
                total_hits += masked.hit_count;
                out_blocks.push(json!({
                    "id": block.id,
                    "kind": block.kind,
                    "content": masked.masked_text,
                    "hit_count": masked.hit_count,
                }));
            }

            let cat_vec: Vec<String> = cats.into_iter().collect();
            emit_event_detailed(
                state,
                "gate_safe_read",
                total_hits,
                &cat_vec,
                &cat_counts,
                &[],
                &[],
                any_truncated,
                Some(session_id),
                None,
                None,
                false,
            );

            let mut warnings = extracted.warnings;
            if any_truncated {
                warnings.push("NER input truncated at max_ner_chars; trailing text was not scanned by Layer 2".to_string());
            }
            let mut out = json!({
                "blocks": out_blocks,
                "warnings": warnings,
                "has_hidden_sheets": extracted.has_hidden_sheets,
                "has_comments": extracted.has_comments,
                "total_hits": total_hits,
                "categories": cat_vec,
            });
            if any_truncated {
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("truncated".to_string(), json!(true));
                }
            }
            Ok(json!({
                "content": [{ "type": "text", "text": out.to_string() }]
            }))
        }
        "gate_set_mode" => {
            let mode_raw = args
                .get("mode")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .ok_or((-32602, "Missing 'mode' argument".to_string()))?;

            let (new_mode, effective_str) = if mode_raw.eq_ignore_ascii_case("default")
                || mode_raw.eq_ignore_ascii_case("reset")
            {
                (None, preset_as_str(state.config.preset))
            } else if let Some(sm) = SessionMode::from_str_opt(mode_raw) {
                if sm == SessionMode::BypassPii && !state.config.allow_bypass_pii {
                    return Err((
                        -32602,
                        "bypass_pii mode is disabled (allow_bypass_pii = false)".to_string(),
                    ));
                }
                (Some(sm), sm.as_str())
            } else {
                return Err((
                    -32602,
                    "Invalid 'mode': expected strict, standard, minimal, bypass_pii, or default"
                        .to_string(),
                ));
            };

            let local_locked = {
                let mut vs = state.vaults.lock().await;
                let locked = vs.is_session_local_only_locked(session_id);
                vs.get_or_create_mut(session_id).set_mode(new_mode);
                locked
            };

            emit_mode_event(state, "gate_set_mode", effective_str, local_locked);

            let out = json!({
                "status": "ok",
                "session_id": session_id,
                "mode": effective_str,
                "layer0_enforced": true,
                "local_only_locked": local_locked,
            });
            Ok(json!({
                "content": [{ "type": "text", "text": out.to_string() }]
            }))
        }
        _ => Err((-32601, format!("Unknown tool: {name}"))),
    }
}

async fn handle_anthropic_messages(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy_anthropic(state, "/v1/messages", headers, body, MaskMode::CommitToVault).await
}

async fn handle_anthropic_count_tokens(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy_anthropic(
        state,
        "/v1/messages/count_tokens",
        headers,
        body,
        MaskMode::EphemeralReadOnly,
    )
    .await
}

async fn proxy_anthropic(
    state: Arc<AppState>,
    path: &str,
    headers: HeaderMap,
    raw_body: Bytes,
    mode: MaskMode,
) -> Response {
    if state.config.require_proxy_auth {
        let bearer_ok = check_bearer(&headers, &state.session_token);
        let x_api_ok = headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .map(|k| constant_time_eq(k.trim(), &state.session_token))
            .unwrap_or(false);
        if !bearer_ok && !x_api_ok {
            return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
        }
    }
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    state.last_proxy_at.store(now_secs, Ordering::Relaxed);
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok());
    let ce = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok());

    let decoded = match decode_request_body_with_limit(
        &raw_body,
        ct,
        ce,
        state.config.max_request_bytes as usize,
    ) {
        Ok(b) => b,
        Err(WireError::Forbidden(msg)) => return (StatusCode::FORBIDDEN, msg).into_response(),
        Err(WireError::UnsupportedEncoding(enc)) => {
            return (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                format!("Unsupported Content-Encoding: {enc}"),
            )
                .into_response()
        }
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };

    let mut json_body: Value = match serde_json::from_slice(&decoded) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, format!("Invalid JSON: {e}")).into_response(),
    };

    let header_sess = headers
        .get("X-Syki-Session")
        .and_then(|v| v.to_str().ok());
    let session_id = derive_session_id(header_sess, &json_body);
    let prefix_session_id = derive_session_id(None, &json_body);

    let (is_local_locked, session_mode) = {
        let vaults = state.vaults.lock().await;
        let locked = vaults.is_session_local_only_locked(&session_id)
            || vaults.is_session_local_only_locked(&prefix_session_id);
        let mode = vaults
            .session_mode(&session_id)
            .or_else(|| vaults.session_mode(&prefix_session_id));
        (locked, mode)
    };
    let (enabled, _effective_mode_str) =
        resolve_effective_mode(None, session_mode, state.config.preset);

    let local_offload_configured = state.config.routing.enabled
        && state.config.routing.offload_target == OffloadTarget::LocalOpenAi
        && path == "/v1/messages";
    let pure_text = is_pure_text_offload_eligible(&json_body);
    let under_max_tokens = match state.config.routing.offload_no_tools_max_tokens {
        Some(limit) => json_body
            .get("max_tokens")
            .and_then(|v| v.as_u64())
            .map(|n| n <= limit as u64)
            .unwrap_or(false),
        None => true,
    };

    if is_local_locked {
        if local_offload_configured && pure_text {
            return proxy_to_local_openai(
                state,
                path,
                &session_id,
                &prefix_session_id,
                &json_body,
            )
            .await;
        }
        emit_event_meta(
            &state,
            path,
            0,
            &[],
            None,
            Some("Session is locked to local-only mode"),
            true,
        );
        let err_json = json!({
            "type": "error",
            "error": {
                "type": "invalid_request_error",
                "message": "Session is locked to local-only mode"
            }
        });
        return (StatusCode::FORBIDDEN, Json(err_json)).into_response();
    }

    if local_offload_configured && pure_text && under_max_tokens {
        return proxy_to_local_openai(
            state,
            path,
            &session_id,
            &prefix_session_id,
            &json_body,
        )
        .await;
    }

    let media_handling = match state.config.media_policy {
        MediaPolicy::Block => MediaHandling::ReplaceWithNotice,
        MediaPolicy::Pass => MediaHandling::Pass,
        MediaPolicy::PassWithWarning => MediaHandling::PassWithWarning,
    };
    let thinking_handling = match state.config.thinking_policy {
        ThinkingPolicy::Keep => ThinkingHandling::Keep,
        ThinkingPolicy::Mask => ThinkingHandling::Mask,
    };
    let preview_orig = state
        .config
        .enable_preview_api
        .then(|| serde_json::to_string(&json_body).unwrap_or_default());
    let truncated_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));

    // Phase 1 (unlocked): precompute Layer 0/1/2 spans without holding `vaults` mutex
    let precomputed = Arc::new(AsyncMutex::new(HashMap::<String, Vec<DetectedSpan>>::new()));
    {
        let mut scan_clone = json_body.clone();
        let mut scratch_vault = syki_gate_core::vault::SessionVault::new(PlaceholderFormat::default());
        let state_ref = Arc::clone(&state);
        let pre_ref = Arc::clone(&precomputed);
        let trunc_ref = Arc::clone(&truncated_flag);
        let pre_res = patch_outbound_request_with_policies(
            &mut scan_clone,
            &mut scratch_vault,
            mode,
            media_handling,
            thinking_handling,
            |txt| {
                let st = Arc::clone(&state_ref);
                let pre = Arc::clone(&pre_ref);
                let tr = Arc::clone(&trunc_ref);
                async move {
                    {
                        let map = pre.lock().await;
                        if let Some(cached) = map.get(&txt) {
                            return Ok(cached.clone());
                        }
                    }
                    let (spans, is_trunc) = detect_all_spans_with_meta(&st, &txt, enabled).await?;
                    if is_trunc {
                        tr.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    pre.lock().await.insert(txt, spans.clone());
                    Ok(spans)
                }
            },
        )
        .await;
        match pre_res {
            Ok(_) => {}
            Err(WireError::Forbidden(msg)) => return (StatusCode::FORBIDDEN, msg).into_response(),
            Err(WireError::UnsupportedEncoding(enc)) => {
                return (
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    format!("Unsupported Content-Encoding: {enc}"),
                )
                    .into_response()
            }
            Err(WireError::Detection(msg)) if msg.starts_with("PayloadTooLarge:") => {
                return (StatusCode::PAYLOAD_TOO_LARGE, msg).into_response();
            }
            Err(e) => return (StatusCode::BAD_GATEWAY, e.to_string()).into_response(),
        }
    }

    // Phase 2 (locked, synchronous lookup only — zero `.await` inference inside mutex)
    let stats = {
        let pre_map = precomputed.lock().await;
        let mut vaults = state.vaults.lock().await;
        let vault = vaults.get_or_create_mut(&session_id);
        patch_outbound_request_with_policies(
            &mut json_body,
            vault,
            mode,
            media_handling,
            thinking_handling,
            |txt| {
                let spans = pre_map.get(&txt).cloned().unwrap_or_default();
                std::future::ready(Ok(spans))
            },
        )
        .await
    };

    let stats = match stats {
        Ok(s) => s,
        Err(WireError::Forbidden(msg)) => return (StatusCode::FORBIDDEN, msg).into_response(),
        Err(WireError::UnsupportedEncoding(enc)) => {
            return (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                format!("Unsupported Content-Encoding: {enc}"),
            )
                .into_response()
        }
        Err(e) => return (StatusCode::BAD_GATEWAY, e.to_string()).into_response(),
    };

    let cat_vec: Vec<String> = stats.categories.into_iter().collect();
    let is_truncated = truncated_flag.load(std::sync::atomic::Ordering::Relaxed);

    if state.config.routing.on_layer0_secret == Layer0Policy::Block && stats.has_layer0_secret {
        emit_event_meta(
            &state,
            path,
            stats.hit_count,
            &cat_vec,
            None,
            Some("layer0_secret_detected"),
            false,
        );
        let err_json = json!({
            "type": "error",
            "error": {
                "type": "invalid_request_error",
                "message": "Request blocked by syki-gate: Layer 0 secret detected"
            }
        });
        return (StatusCode::FORBIDDEN, Json(err_json)).into_response();
    }

    let mut route_model: Option<String> = None;
    if state.config.routing.enabled
        && state.config.routing.offload_target == OffloadTarget::SameWire
    {
        if let (Some(ref lw_model), Some(max_tok)) = (
            &state.config.routing.lightweight_model,
            state.config.routing.offload_no_tools_max_tokens,
        ) {
            if let GateAction::Route {
                target: RouteTarget::SameWireModel(m),
                ..
            } = apply_lightweight_routing(&mut json_body, lw_model, max_tok)
            {
                route_model = Some(m);
            }
        }
    }

    let eid = emit_event_detailed(
        &state,
        path,
        stats.hit_count,
        &cat_vec,
        &stats.category_counts,
        &stats.tokens,
        &stats.span_positions,
        is_truncated,
        Some(&session_id),
        route_model.as_deref(),
        None,
        false,
    );
    if let Some(orig_preview) = preview_orig {
        let masked_preview = serde_json::to_string(&json_body).unwrap_or_default();
        if let Ok(mut pv) = state.previews.lock() {
            pv.push_front((eid, orig_preview, masked_preview));
            while pv.len() > MAX_RECENT_EVENTS {
                pv.pop_back();
            }
        }
    }

    let outbound_bytes = match serde_json::to_vec(&json_body) {
        Ok(b) => b,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    let upstream_url = format!(
        "{}{}",
        state.config.anthropic_upstream_url.trim_end_matches('/'),
        path
    );
    let mut req_builder = state
        .http_client
        .post(&upstream_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::ACCEPT_ENCODING, "identity")
        .body(outbound_bytes);

    for (name, value) in headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "content-length"
                | "content-encoding"
                | "accept-encoding"
                | "content-type"
                | "x-syki-session"
                | "cookie"
                | "proxy-authorization"
                | "connection"
                | "transfer-encoding"
        ) || (!state.config.forward_authorization && lower == "authorization")
            || (state.config.require_proxy_auth
                && lower == "x-api-key"
                && value
                    .to_str()
                    .map(|v| constant_time_eq(v.trim(), &state.session_token))
                    .unwrap_or(false))
        {
            continue;
        }
        if let Ok(r_name) = reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes()) {
            if let Ok(r_val) = reqwest::header::HeaderValue::from_bytes(value.as_bytes()) {
                req_builder = req_builder.header(r_name, r_val);
            }
        }
    }

    let upstream_resp = match req_builder.send().await {
        Ok(r) => r,
        Err(e) => {
            return (StatusCode::BAD_GATEWAY, format!("Upstream error: {e}")).into_response()
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::BAD_GATEWAY);
    let resp_ct = upstream_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let mut passthrough_headers = HeaderMap::new();
    for (name, value) in upstream_resp.headers().iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "content-length" | "transfer-encoding" | "connection" | "content-encoding"
        ) {
            continue;
        }
        if let Ok(h_name) = HeaderName::from_bytes(name.as_str().as_bytes()) {
            if let Ok(h_val) = HeaderValue::from_bytes(value.as_bytes()) {
                passthrough_headers.insert(h_name, h_val);
            }
        }
    }
    if is_truncated {
        passthrough_headers.insert(
            HeaderName::from_static("x-syki-truncated"),
            HeaderValue::from_static("1"),
        );
    }
    if stats.media_warning {
        passthrough_headers.insert(
            HeaderName::from_static("x-syki-media-warning"),
            HeaderValue::from_static("1"),
        );
    }

    if !status.is_success() {
        let err_bytes = upstream_resp.bytes().await.unwrap_or_default();
        if let Ok(mut err_json) = serde_json::from_slice::<Value>(&err_bytes) {
            {
                let mut vaults = state.vaults.lock().await;
                let vault = vaults.get_or_create_mut(&session_id);
                rehydrate_inbound_response(&mut err_json, vault);
            }
            if let Ok(rehydrated) = serde_json::to_vec(&err_json) {
                return (status, passthrough_headers, rehydrated).into_response();
            }
        }
        return (status, passthrough_headers, err_bytes).into_response();
    }

    if resp_ct.contains("text/event-stream") {
        let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(64);
        let state_bg = Arc::clone(&state);
        let sess_bg = session_id.clone();
        let mut byte_stream = upstream_resp.bytes_stream();
        let emit_rehydrate_ev = state.config.enable_rehydrate_events;

        tokio::spawn(async move {
            let mut rehydrator = SseRehydrator::new();
            while let Some(item) = byte_stream.next().await {
                let Ok(chunk) = item else {
                    break;
                };
                let frames = {
                    let mut vaults = state_bg.vaults.lock().await;
                    let vault = vaults.get_or_create_mut(&sess_bg);
                    rehydrator.push_bytes(&chunk, vault)
                };
                for f in frames {
                    if tx.send(Ok(Bytes::from(f))).await.is_err() {
                        return;
                    }
                }
            }
            let tail_frames = {
                let mut vaults = state_bg.vaults.lock().await;
                let vault = vaults.get_or_create_mut(&sess_bg);
                rehydrator.finish(vault)
            };
            for f in tail_frames {
                if tx.send(Ok(Bytes::from(f))).await.is_err() {
                    break;
                }
            }
            if emit_rehydrate_ev {
                let marker = "event: syki_rehydrated\ndata: {\"status\":\"done\"}\n\n";
                let _ = tx.send(Ok(Bytes::from(marker))).await;
            }
        });

        let body = axum::body::Body::from_stream(ReceiverStream::new(rx));
        return (status, passthrough_headers, body).into_response();
    }

    let resp_bytes = match read_bounded_response_bytes(upstream_resp, 32 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => {
            return (StatusCode::BAD_GATEWAY, format!("Upstream read error: {e}")).into_response()
        }
    };

    if let Ok(mut resp_json) = serde_json::from_slice::<Value>(&resp_bytes) {
        {
            let mut vaults = state.vaults.lock().await;
            let vault = vaults.get_or_create_mut(&session_id);
            rehydrate_inbound_response(&mut resp_json, vault);
        }
        if let Ok(rehydrated) = serde_json::to_vec(&resp_json) {
            return (status, passthrough_headers, rehydrated).into_response();
        }
    }

    (status, passthrough_headers, resp_bytes).into_response()
}

async fn read_bounded_response_bytes(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Bytes, String> {
    let mut stream = resp.bytes_stream();
    let mut buf = Vec::new();
    while let Some(item) = stream.next().await {
        let chunk = item.map_err(|e| format!("stream chunk: {e}"))?;
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("response exceeds maximum size ({max_bytes} bytes)"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(buf))
}

async fn proxy_to_local_openai(
    state: Arc<AppState>,
    path: &str,
    session_id: &str,
    prefix_session_id: &str,
    anthropic_body: &Value,
) -> Response {
    if state.config.routing.block_on_layer0_secret && has_layer0_secret_in_request(anthropic_body) {
        emit_event_meta(
            &state,
            path,
            0,
            &[],
            None,
            Some("layer0_secret_detected"),
            false,
        );
        let err_json = json!({
            "type": "error",
            "error": {
                "type": "invalid_request_error",
                "message": "Request blocked by syki-gate: Layer 0 secret detected"
            }
        });
        return (StatusCode::FORBIDDEN, Json(err_json)).into_response();
    }

    let local_url = match state.config.routing.effective_local_openai_url() {
        Ok(Some(u)) => u,
        Ok(None) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "type": "error",
                    "error": { "type": "api_error", "message": "local_openai_url is not configured" }
                })),
            )
                .into_response();
        }
        Err(msg) => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "type": "error",
                    "error": { "type": "invalid_request_error", "message": msg }
                })),
            )
                .into_response();
        }
    };

    // Engage one-way ratchet on BOTH session_id and prefix_session_id BEFORE sending raw plaintext
    {
        let mut vaults = state.vaults.lock().await;
        if let Err(msg) = vaults
            .lock_session_local_only(session_id)
            .and_then(|_| vaults.lock_session_local_only(prefix_session_id))
        {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "type": "error",
                    "error": { "type": "invalid_request_error", "message": msg }
                })),
            )
                .into_response();
        }
        let _ = vaults.get_or_create_mut(session_id);
    }

    let target_model = state
        .config
        .routing
        .local_model
        .as_deref()
        .unwrap_or("syki-lite")
        .to_string();
    let openai_body = convert_anthropic_to_openai(anthropic_body, Some(&target_model));
    emit_event_meta(&state, path, 0, &[], Some(&target_model), None, true);

    let outbound_bytes = match serde_json::to_vec(&openai_body) {
        Ok(b) => b,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    let upstream_resp = match state
        .http_client
        .post(&local_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::ACCEPT_ENCODING, "identity")
        .body(outbound_bytes)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            let err_json = normalize_local_error_response(502, e.to_string().as_bytes());
            return (StatusCode::BAD_GATEWAY, Json(err_json)).into_response();
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::BAD_GATEWAY);
    if !status.is_success() {
        let err_bytes = upstream_resp.bytes().await.unwrap_or_default();
        let err_json = normalize_local_error_response(status.as_u16(), &err_bytes);
        return (status, Json(err_json)).into_response();
    }

    let is_stream = anthropic_body.get("stream").and_then(|v| v.as_bool()) == Some(true);
    let resp_ct = upstream_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    if is_stream || resp_ct.contains("text/event-stream") {
        let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(64);
        let mut byte_stream = upstream_resp.bytes_stream();
        let model_clone = target_model.clone();

        tokio::spawn(async move {
            let mut conv = OpenAiToAnthropicSse::new(model_clone);
            while let Some(item) = byte_stream.next().await {
                let Ok(chunk) = item else {
                    break;
                };
                for frame in conv.push_bytes(&chunk) {
                    if tx.send(Ok(Bytes::from(frame))).await.is_err() {
                        return;
                    }
                }
            }
            for frame in conv.finish() {
                if tx.send(Ok(Bytes::from(frame))).await.is_err() {
                    break;
                }
            }
        });

        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream; charset=utf-8"),
        );
        hdrs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        let body = axum::body::Body::from_stream(ReceiverStream::new(rx));
        return (StatusCode::OK, hdrs, body).into_response();
    }

    let resp_bytes = match read_bounded_response_bytes(upstream_resp, 32 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => {
            let err_json = normalize_local_error_response(502, e.to_string().as_bytes());
            return (StatusCode::BAD_GATEWAY, Json(err_json)).into_response();
        }
    };
    match serde_json::from_slice::<Value>(&resp_bytes) {
        Ok(oai_json) => {
            let anth = convert_openai_to_anthropic_response(&oai_json, &target_model);
            (StatusCode::OK, Json(anth)).into_response()
        }
        Err(e) => {
            let err_json = normalize_local_error_response(502, e.to_string().as_bytes());
            (StatusCode::BAD_GATEWAY, Json(err_json)).into_response()
        }
    }
}
