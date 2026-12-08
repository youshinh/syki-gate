use flate2::read::GzDecoder;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::io::Read;
use syki_filter_core::placeholder::{PlaceholderFormat, IRREVERSIBLE_MASK};
use syki_filter_core::{DetectedSpan, Layer};
use syki_gate_core::ir::{GateAction, RouteTarget};
use syki_gate_core::vault::SessionVault;
use thiserror::Error;

const MAX_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum WireError {
    #[error("Forbidden (Fail-Closed): {0}")]
    Forbidden(String),
    #[error("Unsupported Content-Encoding (Fail-Closed): {0}")]
    UnsupportedEncoding(String),
    #[error("Bad request JSON: {0}")]
    BadJson(String),
    #[error("Detection error: {0}")]
    Detection(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskMode {
    /// Normal `/v1/messages`: commit new mappings into the session vault.
    CommitToVault,
    /// `/v1/messages/count_tokens`: read existing vault mappings only; use ephemeral labels
    /// for unseen PII without polluting vault counters.
    EphemeralReadOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaHandling {
    FailClosed,
    ReplaceWithNotice,
    Pass,
    PassWithWarning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThinkingHandling {
    Keep,
    Mask,
}

#[derive(Debug, Default, Clone)]
pub struct PatchStats {
    pub hit_count: usize,
    pub categories: BTreeSet<String>,
    pub category_counts: BTreeMap<String, usize>,
    pub tokens: Vec<String>,
    pub span_positions: Vec<(usize, usize)>,
    pub has_layer0_secret: bool,
    pub media_replaced_count: usize,
    pub media_warning: bool,
}

struct EphemeralOverlay {
    format: PlaceholderFormat,
    counters: HashMap<String, usize>,
    ephemeral_map: HashMap<(String, [u8; 32]), String>,
    used: HashSet<String>,
}

impl EphemeralOverlay {
    fn new(format: PlaceholderFormat) -> Self {
        Self {
            format,
            counters: HashMap::new(),
            ephemeral_map: HashMap::new(),
            used: HashSet::new(),
        }
    }

    fn apply_spans_ephemeral(
        &mut self,
        text: &str,
        spans: &[DetectedSpan],
        vault: &mut SessionVault,
    ) -> (String, usize) {
        if text.is_empty() || spans.is_empty() {
            return (text.to_string(), 0);
        }

        let mut replacements = Vec::with_capacity(spans.len());
        for sp in spans {
            if sp.irreversible {
                replacements.push(IRREVERSIBLE_MASK.to_string());
                continue;
            }
            let orig = &text[sp.start..sp.end];
            if let Some(existing) = vault.lookup_token_with_custom(
                sp.category,
                sp.custom_category.as_deref(),
                orig,
            ) {
                replacements.push(existing);
                continue;
            }
            let hash = *blake3::hash(orig.as_bytes()).as_bytes();
            let prefix = sp.token_prefix();
            let cat_key = sp.event_category_name();
            let key = (cat_key, hash);
            let tok = if let Some(ep) = self.ephemeral_map.get(&key) {
                ep.clone()
            } else {
                let mut c = *self.counters.get(&prefix).unwrap_or(&0);
                let cand = loop {
                    let candidate = self.format.format_token_prefix(&prefix, c);
                    c += 1;
                    if !vault.is_token_used(&candidate)
                        && !self.used.contains(&candidate)
                        && !text.contains(&candidate)
                    {
                        break candidate;
                    }
                };
                self.counters.insert(prefix, c);
                self.used.insert(cand.clone());
                self.ephemeral_map.insert(key, cand.clone());
                cand
            };
            replacements.push(tok);
        }

        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for (sp, repl) in spans.iter().zip(replacements.iter()) {
            out.push_str(&text[cursor..sp.start]);
            out.push_str(repl);
            cursor = sp.end;
        }
        out.push_str(&text[cursor..]);
        (out, spans.len())
    }
}

pub fn decode_request_body(
    raw: &[u8],
    content_type: Option<&str>,
    content_encoding: Option<&str>,
) -> Result<Vec<u8>, WireError> {
    decode_request_body_with_limit(raw, content_type, content_encoding, MAX_DECOMPRESSED_BYTES)
}

pub fn decode_request_body_with_limit(
    raw: &[u8],
    content_type: Option<&str>,
    content_encoding: Option<&str>,
    max_decompressed_bytes: usize,
) -> Result<Vec<u8>, WireError> {
    if let Some(ct) = content_type {
        if ct.to_ascii_lowercase().contains("multipart/form-data") {
            return Err(WireError::Forbidden(
                "multipart/form-data is blocked by default (Fail-Closed)".to_string(),
            ));
        }
    }

    let enc = content_encoding
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if enc.is_empty() || enc == "identity" {
        return Ok(raw.to_vec());
    }

    if enc == "gzip" {
        let decoder = GzDecoder::new(raw);
        let mut limited = decoder.take((max_decompressed_bytes + 1) as u64);
        let mut out = Vec::new();
        limited
            .read_to_end(&mut out)
            .map_err(|e| WireError::BadJson(format!("gzip decode error: {e}")))?;
        if out.len() > max_decompressed_bytes {
            return Err(WireError::Forbidden(
                "gzip payload exceeds maximum decompressed size".to_string(),
            ));
        }
        return Ok(out);
    }

    Err(WireError::UnsupportedEncoding(enc))
}

/// Derive session ID from `X-Syki-Session` header if present, otherwise
/// `blake3(system + first user message prefix)`.
pub fn derive_session_id(header_session: Option<&str>, body: &Value) -> String {
    if let Some(s) = header_session {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    let mut hasher = blake3::Hasher::new();
    if let Some(sys) = body.get("system") {
        let sys_str = extract_text_preview(sys, 512);
        hasher.update(sys_str.as_bytes());
    }
    hasher.update(b"\0");
    if let Some(msgs) = body.get("messages").and_then(|m| m.as_array()) {
        for msg in msgs {
            if msg.get("role").and_then(|r| r.as_str()) == Some("user") {
                if let Some(content) = msg.get("content") {
                    let preview = extract_text_preview(content, 512);
                    hasher.update(preview.as_bytes());
                }
                break;
            }
        }
    }
    format!("auto-{}", hasher.finalize().to_hex())
}

fn extract_text_preview(val: &Value, max_bytes: usize) -> String {
    let mut buf = String::new();
    match val {
        Value::String(s) => {
            for ch in s.chars() {
                if buf.len() + ch.len_utf8() > max_bytes {
                    break;
                }
                buf.push(ch);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                if let Some(t) = item.get("text").and_then(|x| x.as_str()) {
                    for ch in t.chars() {
                        if buf.len() + ch.len_utf8() > max_bytes {
                            return buf;
                        }
                        buf.push(ch);
                    }
                }
            }
        }
        _ => {}
    }
    buf
}

async fn mask_string_in_place<F, Fut>(
    s: &mut String,
    vault: &mut SessionVault,
    mode: MaskMode,
    overlay: &mut EphemeralOverlay,
    stats: &mut PatchStats,
    detect: &mut F,
) -> Result<(), WireError>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<Vec<DetectedSpan>, String>>,
{
    if s.is_empty() {
        return Ok(());
    }
    let spans = detect(s.clone()).await.map_err(WireError::Detection)?;
    if spans.is_empty() && mode != MaskMode::CommitToVault {
        return Ok(());
    }
    for sp in &spans {
        if sp.layer == Layer::Layer0 || sp.irreversible {
            stats.has_layer0_secret = true;
        }
        let prefix = sp.event_category_name();
        stats.categories.insert(prefix);
        if stats.span_positions.len() < 64 {
            stats.span_positions.push((sp.start, sp.end.saturating_sub(sp.start)));
        }
    }
    match mode {
        MaskMode::CommitToVault => {
            let res = vault.apply_spans(s, &spans);
            stats.hit_count += res.hit_count;
            for m in res.mappings {
                let pfx = if m.category == syki_filter_core::Category::Custom {
                    m.custom_category
                        .as_deref()
                        .map(str::trim)
                        .filter(|c| !c.is_empty())
                        .unwrap_or_else(|| m.category.token_prefix())
                        .to_string()
                } else {
                    m.category.token_prefix().to_string()
                };
                stats.categories.insert(pfx.clone());
                *stats.category_counts.entry(pfx).or_insert(0) += m.count;
                if stats.tokens.len() < 64 && !stats.tokens.contains(&m.token) {
                    stats.tokens.push(m.token);
                }
            }
            *s = res.masked_text;
        }
        MaskMode::EphemeralReadOnly => {
            for sp in &spans {
                let pfx = sp.event_category_name();
                *stats.category_counts.entry(pfx).or_insert(0) += 1;
            }
            let (masked, hits) = overlay.apply_spans_ephemeral(s, &spans, vault);
            stats.hit_count += hits;
            *s = masked;
        }
    }
    Ok(())
}

fn mask_json_leaves<'a, F, Fut>(
    val: &'a mut Value,
    vault: &'a mut SessionVault,
    mode: MaskMode,
    overlay: &'a mut EphemeralOverlay,
    stats: &'a mut PatchStats,
    detect: &'a mut F,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), WireError>> + Send + 'a>>
where
    F: FnMut(String) -> Fut + Send,
    Fut: Future<Output = Result<Vec<DetectedSpan>, String>> + Send,
{
    Box::pin(async move {
        match val {
            Value::String(s) => {
                mask_string_in_place(s, vault, mode, overlay, stats, detect).await?;
            }
            Value::Array(arr) => {
                for item in arr.iter_mut() {
                    mask_json_leaves(item, vault, mode, overlay, stats, detect).await?;
                }
            }
            Value::Object(map) => {
                for (_k, v) in map.iter_mut() {
                    mask_json_leaves(v, vault, mode, overlay, stats, detect).await?;
                }
            }
            _ => {}
        }
        Ok(())
    })
}

async fn patch_content_array<F, Fut>(
    arr: &mut Vec<Value>,
    vault: &mut SessionVault,
    mode: MaskMode,
    media: MediaHandling,
    thinking: ThinkingHandling,
    overlay: &mut EphemeralOverlay,
    stats: &mut PatchStats,
    detect: &mut F,
) -> Result<(), WireError>
where
    F: FnMut(String) -> Fut + Send,
    Fut: Future<Output = Result<Vec<DetectedSpan>, String>> + Send,
{
    for block in arr.iter_mut() {
        let btype = block
            .get("type")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .to_string();

        match btype.as_str() {
            "thinking" => {
                if thinking == ThinkingHandling::Mask {
                    if let Some(Value::String(txt)) = block.get_mut("thinking") {
                        mask_string_in_place(txt, vault, mode, overlay, stats, detect).await?;
                    }
                }
                continue;
            }
            "redacted_thinking" => {
                continue;
            }
            "image" | "document" => {
                handle_media_block(block, &btype, media, stats)?;
            }
            "text" => {
                if let Some(Value::String(txt)) = block.get_mut("text") {
                    mask_string_in_place(txt, vault, mode, overlay, stats, detect).await?;
                }
            }
            "tool_use" => {
                if let Some(input) = block.get_mut("input") {
                    mask_json_leaves(input, vault, mode, overlay, stats, detect).await?;
                }
            }
            "tool_result" => {
                if let Some(content) = block.get_mut("content") {
                    match content {
                        Value::String(s) => {
                            mask_string_in_place(s, vault, mode, overlay, stats, detect).await?;
                        }
                        Value::Array(sub_arr) => {
                            for item in sub_arr.iter_mut() {
                                let stype = item
                                    .get("type")
                                    .and_then(|t| t.as_str())
                                    .unwrap_or("")
                                    .to_string();
                                if stype == "image" || stype == "document" {
                                    handle_media_block(item, &stype, media, stats)?;
                                    continue;
                                }
                                if stype == "thinking" || stype == "redacted_thinking" {
                                    continue;
                                }
                                if stype == "text" {
                                    if let Some(Value::String(txt)) = item.get_mut("text") {
                                        mask_string_in_place(txt, vault, mode, overlay, stats, detect)
                                            .await?;
                                    }
                                } else {
                                    mask_json_leaves(item, vault, mode, overlay, stats, detect)
                                        .await?;
                                }
                            }
                        }
                        Value::Object(_) => {
                            mask_json_leaves(content, vault, mode, overlay, stats, detect)
                                .await?;
                        }
                        _ => {}
                    }
                }
            }
            _ => {
                // Unknown block types pass through 100% unmodified
            }
        }
    }
    Ok(())
}

fn handle_media_block(
    block: &mut Value,
    btype: &str,
    media: MediaHandling,
    stats: &mut PatchStats,
) -> Result<(), WireError> {
    match media {
        MediaHandling::FailClosed => Err(WireError::Forbidden(format!(
            "Base64/binary '{btype}' block is blocked by default (Fail-Closed)"
        ))),
        MediaHandling::ReplaceWithNotice => {
            let mt = block
                .get("source")
                .and_then(|s| s.get("media_type"))
                .and_then(|v| v.as_str())
                .unwrap_or("binary");
            *block = serde_json::json!({
                "type": "text",
                "text": format!("[メディア除去: {btype} ({mt})]")
            });
            stats.media_replaced_count += 1;
            Ok(())
        }
        MediaHandling::Pass => Ok(()),
        MediaHandling::PassWithWarning => {
            stats.media_warning = true;
            Ok(())
        }
    }
}

/// Surgically patch outbound Anthropic `/v1/messages` or `/v1/messages/count_tokens` JSON
/// while preserving key order (`preserve_order`) and leaving unknown fields/blocks intact.
pub async fn patch_outbound_request<F, Fut>(
    body: &mut Value,
    vault: &mut SessionVault,
    mode: MaskMode,
    detect: F,
) -> Result<PatchStats, WireError>
where
    F: FnMut(String) -> Fut + Send,
    Fut: Future<Output = Result<Vec<DetectedSpan>, String>> + Send,
{
    patch_outbound_request_with_policy(body, vault, mode, MediaHandling::FailClosed, detect).await
}

pub async fn patch_outbound_request_with_policy<F, Fut>(
    body: &mut Value,
    vault: &mut SessionVault,
    mode: MaskMode,
    media: MediaHandling,
    detect: F,
) -> Result<PatchStats, WireError>
where
    F: FnMut(String) -> Fut + Send,
    Fut: Future<Output = Result<Vec<DetectedSpan>, String>> + Send,
{
    patch_outbound_request_with_policies(
        body,
        vault,
        mode,
        media,
        ThinkingHandling::Keep,
        detect,
    )
    .await
}

pub async fn patch_outbound_request_with_policies<F, Fut>(
    body: &mut Value,
    vault: &mut SessionVault,
    mode: MaskMode,
    media: MediaHandling,
    thinking: ThinkingHandling,
    mut detect: F,
) -> Result<PatchStats, WireError>
where
    F: FnMut(String) -> Fut + Send,
    Fut: Future<Output = Result<Vec<DetectedSpan>, String>> + Send,
{
    let mut stats = PatchStats::default();
    let mut overlay = EphemeralOverlay::new(PlaceholderFormat::default());

    if let Some(sys) = body.get_mut("system") {
        match sys {
            Value::String(s) => {
                mask_string_in_place(s, vault, mode, &mut overlay, &mut stats, &mut detect)
                    .await?;
            }
            Value::Array(arr) => {
                patch_content_array(
                    arr,
                    vault,
                    mode,
                    media,
                    thinking,
                    &mut overlay,
                    &mut stats,
                    &mut detect,
                )
                .await?;
            }
            _ => {}
        }
    }

    if let Some(Value::Array(tools)) = body.get_mut("tools") {
        for tool in tools.iter_mut() {
            if let Some(Value::String(desc)) = tool.get_mut("description") {
                mask_string_in_place(desc, vault, mode, &mut overlay, &mut stats, &mut detect)
                    .await?;
            }
            if let Some(schema) = tool.get_mut("input_schema") {
                mask_schema_text_fields(
                    schema,
                    vault,
                    mode,
                    &mut overlay,
                    &mut stats,
                    &mut detect,
                )
                .await?;
            }
        }
    }

    if let Some(Value::Array(messages)) = body.get_mut("messages") {
        for msg in messages.iter_mut() {
            if let Some(content) = msg.get_mut("content") {
                match content {
                    Value::String(s) => {
                        mask_string_in_place(
                            s,
                            vault,
                            mode,
                            &mut overlay,
                            &mut stats,
                            &mut detect,
                        )
                        .await?;
                    }
                    Value::Array(arr) => {
                        patch_content_array(
                            arr,
                            vault,
                            mode,
                            media,
                            thinking,
                            &mut overlay,
                            &mut stats,
                            &mut detect,
                        )
                        .await?;
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(stats)
}

fn unmask_json_leaves(val: &mut Value, vault: &mut SessionVault) {
    match val {
        Value::String(s) => {
            *s = vault.unmask(s, true).restored_text;
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                unmask_json_leaves(item, vault);
            }
        }
        Value::Object(map) => {
            for (_k, v) in map.iter_mut() {
                unmask_json_leaves(v, vault);
            }
        }
        _ => {}
    }
}

/// Surgically rehydrate non-streaming Anthropic JSON response (`stream: false`).
/// Leaves `thinking`, `redacted_thinking`, `signature`, and unknown fields/blocks untouched.
pub fn rehydrate_inbound_response(body: &mut Value, vault: &mut SessionVault) {
    if let Some(err_obj) = body.get_mut("error") {
        unmask_json_leaves(err_obj, vault);
    }
    let Some(Value::Array(blocks)) = body.get_mut("content") else {
        return;
    };

    for block in blocks.iter_mut() {
        let btype = block
            .get("type")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .to_string();

        match btype.as_str() {
            "thinking" | "redacted_thinking" => continue,
            "text" => {
                if let Some(Value::String(txt)) = block.get_mut("text") {
                    *txt = vault.unmask(txt, false).restored_text;
                }
            }
            "tool_use" => {
                if let Some(input) = block.get_mut("input") {
                    unmask_json_leaves(input, vault);
                }
            }
            _ => {}
        }
    }
}

pub fn has_active_thinking_config(body: &Value) -> bool {
    match body.get("thinking") {
        None | Some(Value::Null) => false,
        Some(Value::Object(map)) => {
            map.get("type").and_then(|t| t.as_str()) != Some("disabled")
        }
        Some(_) => true,
    }
}

fn mask_schema_text_fields<'a, F, Fut>(
    val: &'a mut Value,
    vault: &'a mut SessionVault,
    mode: MaskMode,
    overlay: &'a mut EphemeralOverlay,
    stats: &'a mut PatchStats,
    detect: &'a mut F,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), WireError>> + Send + 'a>>
where
    F: FnMut(String) -> Fut + Send,
    Fut: Future<Output = Result<Vec<DetectedSpan>, String>> + Send,
{
    Box::pin(async move {
        match val {
            Value::Object(map) => {
                for (k, v) in map.iter_mut() {
                    if matches!(
                        k.as_str(),
                        "description" | "title" | "default" | "examples" | "enum"
                    ) {
                        mask_json_leaves(v, vault, mode, overlay, stats, detect).await?;
                    } else {
                        mask_schema_text_fields(v, vault, mode, overlay, stats, detect).await?;
                    }
                }
            }
            Value::Array(arr) => {
                for item in arr.iter_mut() {
                    mask_schema_text_fields(item, vault, mode, overlay, stats, detect).await?;
                }
            }
            _ => {}
        }
        Ok(())
    })
}

/// Deterministic rule-based routing for Anthropic requests (Phase 2B-1).
/// Offloads `body["model"]` to `lightweight_model` ONLY when:
/// - top-level `thinking` is absent or `"disabled"`
/// - `tools` is missing, null, or an empty array
/// - `messages` history contains no `thinking`, `redacted_thinking`, `tool_use`, or `tool_result`
/// - `max_tokens` is present and `<= max_tokens_limit`
pub fn apply_lightweight_routing(
    body: &mut Value,
    lightweight_model: &str,
    max_tokens_limit: u32,
) -> GateAction {
    if has_active_thinking_config(body) {
        return GateAction::Forward;
    }

    let tools_empty = match body.get("tools") {
        None | Some(Value::Null) => true,
        Some(Value::Array(arr)) => arr.is_empty(),
        _ => false,
    };
    if !tools_empty {
        return GateAction::Forward;
    }

    let Some(max_tok) = body.get("max_tokens").and_then(|v| v.as_u64()) else {
        return GateAction::Forward;
    };
    if max_tok > max_tokens_limit as u64 {
        return GateAction::Forward;
    }

    if let Some(Value::Array(msgs)) = body.get("messages") {
        for msg in msgs {
            if let Some(Value::Array(blocks)) = msg.get("content") {
                for b in blocks {
                    let bt = b.get("type").and_then(|t| t.as_str()).unwrap_or("");
                    if matches!(
                        bt,
                        "thinking" | "redacted_thinking" | "tool_use" | "tool_result"
                    ) {
                        return GateAction::Forward;
                    }
                }
            }
        }
    }

    if let Some(obj) = body.as_object_mut() {
        obj.insert(
            "model".to_string(),
            Value::String(lightweight_model.to_string()),
        );
    }
    GateAction::Route {
        target: RouteTarget::SameWireModel(lightweight_model.to_string()),
        reason: "no_tools_short_max_tokens".to_string(),
    }
}
