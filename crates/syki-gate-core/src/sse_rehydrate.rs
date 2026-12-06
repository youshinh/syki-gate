use crate::vault::SessionVault;
use serde_json::{json, Value};
use std::collections::HashMap;

const MAX_PENDING_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockMode {
    Text,
    InputJson,
    Passthrough,
}

#[derive(Debug, Clone)]
struct BlockState {
    mode: BlockMode,
    tail_buf: String,
}

impl BlockState {
    fn new(mode: BlockMode) -> Self {
        Self {
            mode,
            tail_buf: String::new(),
        }
    }
}

/// Incremental UTF-8 + SSE `\n\n` frame parser and per-`content_block` index rehydrator.
pub struct SseRehydrator {
    utf8_buf: Vec<u8>,
    frame_buf: String,
    blocks: HashMap<u64, BlockState>,
}

impl Default for SseRehydrator {
    fn default() -> Self {
        Self::new()
    }
}

impl SseRehydrator {
    pub fn new() -> Self {
        Self {
            utf8_buf: Vec::new(),
            frame_buf: String::new(),
            blocks: HashMap::new(),
        }
    }

    /// Feed arbitrary byte chunks (even 1 byte at a time, across UTF-8 multibyte boundaries)
    /// and emit complete, rehydrated SSE frames.
    pub fn push_bytes(&mut self, chunk: &[u8], vault: &mut SessionVault) -> Vec<Vec<u8>> {
        self.utf8_buf.extend_from_slice(chunk);
        self.drain_valid_utf8();

        let mut out_frames = Vec::new();
        while let Some((frame, rest)) = split_next_sse_frame(&self.frame_buf) {
            let owned_frame = frame.to_string();
            self.frame_buf = rest.to_string();
            let emitted = self.process_frame(&owned_frame, vault);
            out_frames.extend(emitted);
        }
        out_frames
    }

    /// Flush any remaining buffered UTF-8, partial SSE frame, and per-block tail buffers at EOF.
    pub fn finish(&mut self, vault: &mut SessionVault) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if !self.utf8_buf.is_empty() {
            let lossy = String::from_utf8_lossy(&self.utf8_buf).into_owned();
            self.frame_buf.push_str(&lossy);
            self.utf8_buf.clear();
        }
        if !self.frame_buf.trim().is_empty() {
            let rem = std::mem::take(&mut self.frame_buf);
            out.extend(self.process_frame(&rem, vault));
        }
        out.extend(self.flush_all_blocks(vault));
        out
    }

    fn drain_valid_utf8(&mut self) {
        loop {
            match std::str::from_utf8(&self.utf8_buf) {
                Ok(valid) => {
                    self.frame_buf.push_str(valid);
                    self.utf8_buf.clear();
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        let valid =
                            std::str::from_utf8(&self.utf8_buf[..valid_up_to]).unwrap();
                        self.frame_buf.push_str(valid);
                        self.utf8_buf.drain(..valid_up_to);
                    }
                    if let Some(err_len) = err.error_len() {
                        self.frame_buf.push('\u{FFFD}');
                        self.utf8_buf.drain(..err_len);
                    } else {
                        // Incomplete multibyte sequence at the end of chunk; wait for next bytes
                        break;
                    }
                }
            }
        }
    }

    fn process_frame(&mut self, raw_frame: &str, vault: &mut SessionVault) -> Vec<Vec<u8>> {
        let mut event_name: Option<String> = None;
        let mut data_lines: Vec<&str> = Vec::new();

        for line in raw_frame.lines() {
            if let Some(ev) = line.strip_prefix("event:") {
                event_name = Some(ev.trim().to_string());
            } else if let Some(d) = line.strip_prefix("data:") {
                data_lines.push(d.trim_start());
            }
        }

        if data_lines.is_empty() {
            return vec![format!("{raw_frame}\n\n").into_bytes()];
        }

        let data_str = data_lines.join("\n");
        if data_str == "[DONE]" {
            let mut out = self.flush_all_blocks(vault);
            out.push(format!("{raw_frame}\n\n").into_bytes());
            return out;
        }

        let Ok(mut val) = serde_json::from_str::<Value>(&data_str) else {
            return vec![format!("{raw_frame}\n\n").into_bytes()];
        };

        let msg_type = val
            .get("type")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .to_string();

        match msg_type.as_str() {
            "content_block_start" => {
                if let Some(idx) = val.get("index").and_then(|v| v.as_u64()) {
                    let cb_type = val
                        .get("content_block")
                        .and_then(|c| c.get("type"))
                        .and_then(|t| t.as_str())
                        .unwrap_or("text");
                    let mode = match cb_type {
                        "thinking" | "redacted_thinking" => BlockMode::Passthrough,
                        "tool_use" => BlockMode::InputJson,
                        _ => BlockMode::Text,
                    };
                    self.blocks.insert(idx, BlockState::new(mode));

                    if mode == BlockMode::Passthrough {
                        return vec![format!("{raw_frame}\n\n").into_bytes()];
                    }
                    if mode == BlockMode::Text {
                        if let Some(txt) = val
                            .get("content_block")
                            .and_then(|c| c.get("text"))
                            .and_then(|t| t.as_str())
                            .map(|s| s.to_string())
                        {
                            if !txt.is_empty() {
                                let restored = vault.unmask(&txt, false).restored_text;
                                val["content_block"]["text"] = Value::String(restored);
                                return vec![format_sse_event(
                                    event_name.as_deref().unwrap_or("content_block_start"),
                                    &val,
                                )];
                            }
                        }
                    }
                }
                vec![format!("{raw_frame}\n\n").into_bytes()]
            }
            "content_block_delta" => {
                let Some(idx) = val.get("index").and_then(|v| v.as_u64()) else {
                    return vec![format!("{raw_frame}\n\n").into_bytes()];
                };
                let delta_type = val
                    .get("delta")
                    .and_then(|d| d.get("type"))
                    .and_then(|t| t.as_str())
                    .unwrap_or("");

                let state = self.blocks.entry(idx).or_insert_with(|| {
                    let mode = match delta_type {
                        "thinking_delta" | "signature_delta" => BlockMode::Passthrough,
                        "input_json_delta" => BlockMode::InputJson,
                        _ => BlockMode::Text,
                    };
                    BlockState::new(mode)
                });

                if state.mode == BlockMode::Passthrough
                    || delta_type == "thinking_delta"
                    || delta_type == "signature_delta"
                {
                    // Never alter thinking / redacted_thinking / signature
                    return vec![format!("{raw_frame}\n\n").into_bytes()];
                }

                match state.mode {
                    BlockMode::Text => {
                        let Some(delta_txt) = val
                            .get("delta")
                            .and_then(|d| d.get("text"))
                            .and_then(|t| t.as_str())
                            .map(|s| s.to_string())
                        else {
                            return vec![format!("{raw_frame}\n\n").into_bytes()];
                        };
                        let emitted =
                            push_and_take_ready(&mut state.tail_buf, &delta_txt, false, vault);
                        if emitted.is_empty() {
                            return Vec::new();
                        }
                        val["delta"]["text"] = Value::String(emitted);
                        vec![format_sse_event(
                            event_name.as_deref().unwrap_or("content_block_delta"),
                            &val,
                        )]
                    }
                    BlockMode::InputJson => {
                        let Some(partial) = val
                            .get("delta")
                            .and_then(|d| d.get("partial_json"))
                            .and_then(|t| t.as_str())
                            .map(|s| s.to_string())
                        else {
                            return vec![format!("{raw_frame}\n\n").into_bytes()];
                        };
                        let emitted =
                            push_and_take_ready(&mut state.tail_buf, &partial, true, vault);
                        if emitted.is_empty() {
                            return Vec::new();
                        }
                        val["delta"]["partial_json"] = Value::String(emitted);
                        vec![format_sse_event(
                            event_name.as_deref().unwrap_or("content_block_delta"),
                            &val,
                        )]
                    }
                    BlockMode::Passthrough => vec![format!("{raw_frame}\n\n").into_bytes()],
                }
            }
            "content_block_stop" => {
                let mut out = Vec::new();
                if let Some(idx) = val.get("index").and_then(|v| v.as_u64()) {
                    if let Some(mut state) = self.blocks.remove(&idx) {
                        if let Some(ev) = flush_block_state(idx, &mut state, vault) {
                            out.push(ev);
                        }
                    }
                }
                out.push(format!("{raw_frame}\n\n").into_bytes());
                out
            }
            "message_stop" => {
                let mut out = self.flush_all_blocks(vault);
                out.push(format!("{raw_frame}\n\n").into_bytes());
                out
            }
            _ => vec![format!("{raw_frame}\n\n").into_bytes()],
        }
    }

    fn flush_all_blocks(&mut self, vault: &mut SessionVault) -> Vec<Vec<u8>> {
        let mut indices: Vec<u64> = self.blocks.keys().copied().collect();
        indices.sort_unstable();
        let mut out = Vec::new();
        for idx in indices {
            if let Some(mut state) = self.blocks.remove(&idx) {
                if let Some(ev) = flush_block_state(idx, &mut state, vault) {
                    out.push(ev);
                }
            }
        }
        out
    }
}

fn flush_block_state(idx: u64, state: &mut BlockState, vault: &mut SessionVault) -> Option<Vec<u8>> {
    if state.tail_buf.is_empty() || state.mode == BlockMode::Passthrough {
        return None;
    }
    let rem = std::mem::take(&mut state.tail_buf);
    match state.mode {
        BlockMode::Text => {
            let restored = vault.unmask(&rem, false).restored_text;
            let payload = json!({
                "type": "content_block_delta",
                "index": idx,
                "delta": {
                    "type": "text_delta",
                    "text": restored
                }
            });
            Some(format_sse_event("content_block_delta", &payload))
        }
        BlockMode::InputJson => {
            let restored = vault.unmask_strict_json_fragment(&rem);
            let payload = json!({
                "type": "content_block_delta",
                "index": idx,
                "delta": {
                    "type": "input_json_delta",
                    "partial_json": restored
                }
            });
            Some(format_sse_event("content_block_delta", &payload))
        }
        BlockMode::Passthrough => None,
    }
}

fn push_and_take_ready(
    tail_buf: &mut String,
    incoming: &str,
    is_json_mode: bool,
    vault: &mut SessionVault,
) -> String {
    tail_buf.push_str(incoming);
    if tail_buf.is_empty() {
        return String::new();
    }

    let split_at = compute_safe_flush_boundary(tail_buf);
    if split_at == 0 {
        return String::new();
    }
    let ready = tail_buf[..split_at].to_string();
    *tail_buf = tail_buf[split_at..].to_string();

    if is_json_mode {
        vault.unmask_strict_json_fragment(&ready)
    } else {
        vault.unmask(&ready, false).restored_text
    }
}

/// Determine how many leading bytes of `buf` can be safely unmasked & flushed without splitting
/// a `[[...]]` placeholder token.
/// - Holds at most `MAX_PENDING_BYTES` (32 bytes) when `[[` is detected without a closing `]]`.
/// - Holds a trailing single `[` (1 byte) in case the next chunk starts with `[`.
fn compute_safe_flush_boundary(buf: &str) -> usize {
    if let Some(open_pos) = buf.rfind("[[") {
        let after_open = &buf[open_pos..];
        if after_open.contains("]]") {
            // Complete placeholder in buffer; check if there's a trailing incomplete `[` after it
            if let Some(last_close) = after_open.rfind("]]") {
                let after_close_pos = open_pos + last_close + 2;
                if buf[after_close_pos..].ends_with('[') {
                    return buf.len() - 1;
                }
            }
            return buf.len();
        }
        // `[[` found without `]]`
        if after_open.len() <= MAX_PENDING_BYTES {
            return open_pos;
        }
        // Exceeded 32 bytes without `]]`: not a valid placeholder; flush up to a safe char boundary
        let excess_end = buf.len() - MAX_PENDING_BYTES;
        let mut safe = excess_end;
        while safe > 0 && !buf.is_char_boundary(safe) {
            safe -= 1;
        }
        return safe;
    }

    // No `[[` in buffer, but a single trailing `[` might be the first byte of `[[`
    if buf.ends_with('[') {
        return buf.len() - 1;
    }

    buf.len()
}

fn split_next_sse_frame(buf: &str) -> Option<(&str, &str)> {
    let lf_pos = buf.find("\n\n");
    let crlf_pos = buf.find("\r\n\r\n");
    match (lf_pos, crlf_pos) {
        (Some(a), Some(b)) => {
            if a < b {
                Some((&buf[..a], &buf[a + 2..]))
            } else {
                Some((&buf[..b], &buf[b + 4..]))
            }
        }
        (Some(a), None) => Some((&buf[..a], &buf[a + 2..])),
        (None, Some(b)) => Some((&buf[..b], &buf[b + 4..])),
        (None, None) => None,
    }
}

fn format_sse_event(event: &str, data: &Value) -> Vec<u8> {
    let json_str = serde_json::to_string(data).unwrap_or_else(|_| "{}".to_string());
    format!("event: {event}\ndata: {json_str}\n\n").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use syki_filter_core::placeholder::PlaceholderFormat;
    use syki_filter_core::{Category, DetectedSpan, Layer};

    #[test]
    fn test_sse_1byte_utf8_multiblock_and_stop_flush() {
        let mut vault = SessionVault::new(PlaceholderFormat::default());
        let orig = "日本語テスト株式会社";
        let span = DetectedSpan {
            start: 0,
            end: orig.len(),
            category: Category::Org,
            layer: Layer::Layer2,
            irreversible: false,
            priority: 0,
            score: 0.99,
        };
        let masked = vault.apply_spans(orig, &[span]);
        assert_eq!(masked.masked_text, "[[ORG_A]]");

        let sse_stream = [
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"[[ORG_A]]はそのまま\"}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"宛先: [[\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"ORG_\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"A]]\"}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
        ].join("");

        let mut rehydrator = SseRehydrator::new();
        let mut output_bytes = Vec::new();
        for b in sse_stream.as_bytes() {
            for frame in rehydrator.push_bytes(std::slice::from_ref(b), &mut vault) {
                output_bytes.extend_from_slice(&frame);
            }
        }
        for frame in rehydrator.finish(&mut vault) {
            output_bytes.extend_from_slice(&frame);
        }

        let out_str = String::from_utf8(output_bytes).unwrap();
        // Thinking block (index 0) must remain completely untouched
        assert!(out_str.contains("[[ORG_A]]はそのまま"));
        // Text block (index 1) deltas combined must equal the rehydrated string
        let mut idx1_text = String::new();
        for frame in out_str.split("\n\n") {
            if let Some(data) = frame.lines().find_map(|l| l.strip_prefix("data:")) {
                if let Ok(v) = serde_json::from_str::<Value>(data.trim()) {
                    if v["index"] == 1 {
                        if let Some(t) = v["delta"]["text"].as_str() {
                            idx1_text.push_str(t);
                        }
                    }
                }
            }
        }
        assert_eq!(idx1_text, "宛先: 日本語テスト株式会社");
    }

    #[test]
    fn test_input_json_delta_windows_path_escaping() {
        let mut vault = SessionVault::new(PlaceholderFormat::default());
        let win_secret = "C:\\Users\\taro\\secret\n\"quoted\"\tval";
        let span = DetectedSpan {
            start: 0,
            end: win_secret.len(),
            category: Category::Project,
            layer: Layer::Layer1,
            irreversible: false,
            priority: 2,
            score: 1.0,
        };
        let masked = vault.apply_spans(win_secret, &[span]);
        assert_eq!(masked.masked_text, "[[PRJ_A]]");

        let sse_stream = [
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"Edit\",\"input\":{}}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"old_string\\\":\\\"\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"[[PRJ_\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"A]]\\\"}\"}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        ].join("");

        let mut rehydrator = SseRehydrator::new();
        let mut out = Vec::new();
        for frame in rehydrator.push_bytes(sse_stream.as_bytes(), &mut vault) {
            out.extend_from_slice(&frame);
        }
        for frame in rehydrator.finish(&mut vault) {
            out.extend_from_slice(&frame);
        }
        let out_str = String::from_utf8(out).unwrap();

        let mut partial_combined = String::new();
        for frame in out_str.split("\n\n") {
            if let Some(data) = frame.lines().find_map(|l| l.strip_prefix("data:")) {
                if let Ok(v) = serde_json::from_str::<Value>(data.trim()) {
                    if let Some(pj) = v["delta"]["partial_json"].as_str() {
                        partial_combined.push_str(pj);
                    }
                }
            }
        }
        let parsed: Value = serde_json::from_str(&partial_combined).expect("valid rehydrated JSON");
        assert_eq!(parsed["old_string"].as_str().unwrap(), win_secret);
    }
}
