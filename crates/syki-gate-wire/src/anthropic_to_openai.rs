use crate::anthropic::has_active_thinking_config;
use serde_json::{json, Map, Value};
use syki_filter_core::layer0_secret::detect_layer0_spans;

/// Strictly check whether an Anthropic `/v1/messages` request is pure-text eligible
/// for local OpenAI-compatible offloading:
/// - top-level `thinking` must be absent or `"disabled"`
/// - `tools` must be absent, null, or an empty array
/// - `system` (may be null) and `messages` must contain ONLY text (no `thinking`, `redacted_thinking`,
///   `tool_use`, `tool_result`, `image`, `document`, or unknown block types)
pub fn is_pure_text_offload_eligible(body: &Value) -> bool {
    if has_active_thinking_config(body) {
        return false;
    }

    let tools_empty = match body.get("tools") {
        None | Some(Value::Null) => true,
        Some(Value::Array(arr)) => arr.is_empty(),
        _ => false,
    };
    if !tools_empty {
        return false;
    }

    match body.get("system") {
        None | Some(Value::Null) => {}
        Some(sys) => {
            if !is_pure_text_value(sys) {
                return false;
            }
        }
    }

    let Some(Value::Array(msgs)) = body.get("messages") else {
        return false;
    };
    for msg in msgs {
        let Some(content) = msg.get("content") else {
            return false;
        };
        if !is_pure_text_value(content) {
            return false;
        }
    }

    true
}

fn is_pure_text_value(val: &Value) -> bool {
    match val {
        Value::String(_) => true,
        Value::Array(arr) => arr.iter().all(|item| {
            item.get("type").and_then(|t| t.as_str()) == Some("text")
                && item.get("text").and_then(|t| t.as_str()).is_some()
        }),
        _ => false,
    }
}

/// Check if any `system` or `messages` text in the request triggers Layer 0 secret detection.
pub fn has_layer0_secret_in_request(body: &Value) -> bool {
    if let Some(sys) = body.get("system") {
        if check_layer0_in_content(sys) {
            return true;
        }
    }
    if let Some(Value::Array(msgs)) = body.get("messages") {
        for msg in msgs {
            if let Some(content) = msg.get("content") {
                if check_layer0_in_content(content) {
                    return true;
                }
            }
        }
    }
    false
}

fn check_layer0_in_content(val: &Value) -> bool {
    match val {
        Value::String(s) => !detect_layer0_spans(s).is_empty(),
        Value::Array(arr) => arr.iter().any(|item| {
            item.get("text")
                .and_then(|t| t.as_str())
                .map(|s| !detect_layer0_spans(s).is_empty())
                .unwrap_or(false)
        }),
        _ => false,
    }
}

fn extract_joined_text(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Array(arr) => arr
            .iter()
            .filter_map(|item| item.get("text").and_then(|t| t.as_str()))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// Convert a pure-text Anthropic `/v1/messages` request into an OpenAI `/v1/chat/completions`
/// request WITHOUT pseudonymization (raw plaintext for local trusted model).
pub fn convert_anthropic_to_openai(body: &Value, local_model: Option<&str>) -> Value {
    let mut out = Map::new();

    let model = local_model
        .map(|s| s.to_string())
        .or_else(|| body.get("model").and_then(|m| m.as_str()).map(|s| s.to_string()))
        .unwrap_or_else(|| "syki-lite".to_string());
    out.insert("model".to_string(), Value::String(model));

    let mut oai_msgs = Vec::new();
    if let Some(sys) = body.get("system") {
        let sys_txt = extract_joined_text(sys);
        if !sys_txt.is_empty() {
            oai_msgs.push(json!({ "role": "system", "content": sys_txt }));
        }
    }

    if let Some(Value::Array(msgs)) = body.get("messages") {
        for msg in msgs {
            let role = msg
                .get("role")
                .and_then(|r| r.as_str())
                .unwrap_or("user");
            let content_txt = msg.get("content").map(extract_joined_text).unwrap_or_default();
            oai_msgs.push(json!({ "role": role, "content": content_txt }));
        }
    }
    out.insert("messages".to_string(), Value::Array(oai_msgs));

    if let Some(mt) = body.get("max_tokens") {
        out.insert("max_tokens".to_string(), mt.clone());
    }
    if let Some(temp) = body.get("temperature") {
        out.insert("temperature".to_string(), temp.clone());
    }
    if let Some(tp) = body.get("top_p") {
        out.insert("top_p".to_string(), tp.clone());
    }
    if let Some(stops) = body.get("stop_sequences") {
        out.insert("stop".to_string(), stops.clone());
    }
    if let Some(stream) = body.get("stream") {
        out.insert("stream".to_string(), stream.clone());
        if stream.as_bool() == Some(true) {
            out.insert(
                "stream_options".to_string(),
                json!({ "include_usage": true }),
            );
        }
    }

    Value::Object(out)
}

fn map_finish_reason(reason: Option<&str>) -> &'static str {
    match reason {
        Some("length") => "max_tokens",
        _ => "end_turn",
    }
}

/// Convert non-streaming OpenAI `/v1/chat/completions` JSON response into Anthropic `message` JSON.
pub fn convert_openai_to_anthropic_response(oai: &Value, fallback_model: &str) -> Value {
    let id = oai
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("msg_local");
    let model = oai
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or(fallback_model);

    let choice0 = oai.get("choices").and_then(|c| c.as_array()).and_then(|a| a.first());
    let text = choice0
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|t| t.as_str())
        .unwrap_or("");
    let stop_reason = map_finish_reason(
        choice0
            .and_then(|c| c.get("finish_reason"))
            .and_then(|f| f.as_str()),
    );

    let in_tok = oai
        .get("usage")
        .and_then(|u| u.get("prompt_tokens"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let out_tok = oai
        .get("usage")
        .and_then(|u| u.get("completion_tokens"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    json!({
        "id": id,
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [
            { "type": "text", "text": text }
        ],
        "stop_reason": stop_reason,
        "stop_sequence": null,
        "usage": {
            "input_tokens": in_tok,
            "output_tokens": out_tok
        }
    })
}

/// Normalize local upstream 4xx/5xx error response into Anthropic-compatible error JSON.
pub fn normalize_local_error_response(status: u16, raw_body: &[u8]) -> Value {
    let msg = if let Ok(v) = serde_json::from_slice::<Value>(raw_body) {
        v.get("error")
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| String::from_utf8_lossy(raw_body).chars().take(256).collect())
    } else {
        String::from_utf8_lossy(raw_body).chars().take(256).collect()
    };

    let err_type = match status {
        400 => "invalid_request_error",
        401 => "authentication_error",
        403 => "permission_error",
        404 => "not_found_error",
        429 => "rate_limit_error",
        529 => "overloaded_error",
        _ => "api_error",
    };

    json!({
        "type": "error",
        "error": {
            "type": err_type,
            "message": format!("Local upstream error (HTTP {status}): {msg}")
        }
    })
}

/// Incremental OpenAI SSE (`chat.completion.chunk`) -> Anthropic SSE (`message_start` .. `message_stop`) converter.
pub struct OpenAiToAnthropicSse {
    utf8_buf: Vec<u8>,
    line_buf: String,
    started: bool,
    finished: bool,
    msg_id: String,
    model: String,
    stop_reason: String,
    input_tokens: u64,
    output_tokens: u64,
}

impl OpenAiToAnthropicSse {
    pub fn new(fallback_model: impl Into<String>) -> Self {
        Self {
            utf8_buf: Vec::new(),
            line_buf: String::new(),
            started: false,
            finished: false,
            msg_id: "msg_local".to_string(),
            model: fallback_model.into(),
            stop_reason: "end_turn".to_string(),
            input_tokens: 0,
            output_tokens: 0,
        }
    }

    pub fn push_bytes(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        self.utf8_buf.extend_from_slice(chunk);
        self.drain_valid_utf8();

        let mut out = Vec::new();
        while let Some(nl) = self.line_buf.find('\n') {
            let line = self.line_buf[..nl].trim_end_matches('\r').to_string();
            self.line_buf.drain(..=nl);
            self.process_line(&line, &mut out);
        }
        out
    }

    pub fn finish(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if !self.utf8_buf.is_empty() {
            let lossy = String::from_utf8_lossy(&self.utf8_buf).into_owned();
            self.line_buf.push_str(&lossy);
            self.utf8_buf.clear();
        }
        if !self.line_buf.trim().is_empty() {
            let rem = std::mem::take(&mut self.line_buf);
            self.process_line(rem.trim(), &mut out);
        }
        if !self.finished {
            self.emit_end_sequence(&mut out);
        }
        out
    }

    fn drain_valid_utf8(&mut self) {
        loop {
            match std::str::from_utf8(&self.utf8_buf) {
                Ok(valid) => {
                    self.line_buf.push_str(valid);
                    self.utf8_buf.clear();
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        let valid =
                            std::str::from_utf8(&self.utf8_buf[..valid_up_to]).unwrap();
                        self.line_buf.push_str(valid);
                        self.utf8_buf.drain(..valid_up_to);
                    }
                    if let Some(err_len) = err.error_len() {
                        self.line_buf.push('\u{FFFD}');
                        self.utf8_buf.drain(..err_len);
                    } else {
                        break;
                    }
                }
            }
        }
    }

    fn process_line(&mut self, line: &str, out: &mut Vec<Vec<u8>>) {
        let trimmed = line.trim();
        let Some(data) = trimmed.strip_prefix("data:") else {
            return;
        };
        let payload = data.trim();
        if payload.is_empty() {
            return;
        }
        if payload == "[DONE]" {
            if !self.finished {
                self.emit_end_sequence(out);
            }
            return;
        }

        let Ok(v) = serde_json::from_str::<Value>(payload) else {
            return;
        };

        if let Some(err_obj) = v.get("error") {
            let err_msg = err_obj
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("Local upstream stream error");
            out.push(format_sse(
                "error",
                &json!({
                    "type": "error",
                    "error": {
                        "type": "api_error",
                        "message": err_msg
                    }
                }),
            ));
            self.finished = true;
            return;
        }

        if let Some(id) = v.get("id").and_then(|x| x.as_str()) {
            self.msg_id = id.to_string();
        }
        if let Some(m) = v.get("model").and_then(|x| x.as_str()) {
            self.model = m.to_string();
        }
        if let Some(usage) = v.get("usage") {
            if let Some(pt) = usage.get("prompt_tokens").and_then(|x| x.as_u64()) {
                self.input_tokens = pt;
            }
            if let Some(ct) = usage.get("completion_tokens").and_then(|x| x.as_u64()) {
                self.output_tokens = ct;
            }
        }

        if !self.started {
            self.emit_start_sequence(out);
        }

        if let Some(choice0) = v.get("choices").and_then(|c| c.as_array()).and_then(|a| a.first())
        {
            if let Some(txt) = choice0
                .get("delta")
                .and_then(|d| d.get("content"))
                .and_then(|t| t.as_str())
            {
                if !txt.is_empty() {
                    out.push(format_sse(
                        "content_block_delta",
                        &json!({
                            "type": "content_block_delta",
                            "index": 0,
                            "delta": { "type": "text_delta", "text": txt }
                        }),
                    ));
                }
            }
            if let Some(fr) = choice0.get("finish_reason").and_then(|f| f.as_str()) {
                self.stop_reason = map_finish_reason(Some(fr)).to_string();
            }
        }
    }

    fn emit_start_sequence(&mut self, out: &mut Vec<Vec<u8>>) {
        self.started = true;
        out.push(format_sse(
            "message_start",
            &json!({
                "type": "message_start",
                "message": {
                    "id": self.msg_id,
                    "type": "message",
                    "role": "assistant",
                    "model": self.model,
                    "content": [],
                    "stop_reason": null,
                    "stop_sequence": null,
                    "usage": {
                        "input_tokens": self.input_tokens,
                        "output_tokens": 0
                    }
                }
            }),
        ));
        out.push(format_sse(
            "content_block_start",
            &json!({
                "type": "content_block_start",
                "index": 0,
                "content_block": { "type": "text", "text": "" }
            }),
        ));
    }

    fn emit_end_sequence(&mut self, out: &mut Vec<Vec<u8>>) {
        if !self.started {
            self.emit_start_sequence(out);
        }
        self.finished = true;
        out.push(format_sse(
            "content_block_stop",
            &json!({
                "type": "content_block_stop",
                "index": 0
            }),
        ));
        out.push(format_sse(
            "message_delta",
            &json!({
                "type": "message_delta",
                "delta": {
                    "stop_reason": self.stop_reason,
                    "stop_sequence": null
                },
                "usage": {
                    "input_tokens": self.input_tokens,
                    "output_tokens": self.output_tokens
                }
            }),
        ));
        out.push(format_sse(
            "message_stop",
            &json!({ "type": "message_stop" }),
        ));
    }
}

fn format_sse(event: &str, data: &Value) -> Vec<u8> {
    let s = serde_json::to_string(data).unwrap_or_else(|_| "{}".to_string());
    format!("event: {event}\ndata: {s}\n\n").into_bytes()
}
