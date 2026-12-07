use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::Router;
use flate2::write::GzEncoder;
use flate2::Compression;
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use syki_filter_core::layer1_rules::DictEntry;
use syki_filter_core::{Category, FilterPreset};
use syki_gate_cli::config::SykiGateConfig;
use syki_gate_cli::server::{build_router, AppState};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

#[derive(Default)]
struct MockUpstreamState {
    recorded: Mutex<Vec<RecordedReq>>,
    next_mode: Mutex<MockResponseMode>,
}

#[derive(Clone)]
#[allow(dead_code)]
struct RecordedReq {
    path: String,
    headers: HashMap<String, String>,
    raw_body: String,
    json_body: Value,
}

#[derive(Clone)]
enum MockResponseMode {
    EchoJson,
    StreamOneByte(Vec<u8>),
    ErrorStatus(u16, String, Option<(String, String)>),
}

impl Default for MockResponseMode {
    fn default() -> Self {
        Self::EchoJson
    }
}

async fn mock_upstream_handler(
    State(st): State<Arc<MockUpstreamState>>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let mut hdr_map = HashMap::new();
    for (k, v) in headers.iter() {
        if let Ok(vs) = v.to_str() {
            hdr_map.insert(k.as_str().to_ascii_lowercase(), vs.to_string());
        }
    }
    let raw_body = String::from_utf8_lossy(&body).to_string();
    let json_body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    st.recorded.lock().unwrap().push(RecordedReq {
        path: uri.path().to_string(),
        headers: hdr_map,
        raw_body,
        json_body: json_body.clone(),
    });

    let mode = st.next_mode.lock().unwrap().clone();
    match mode {
        MockResponseMode::EchoJson => {
            if uri.path().ends_with("/count_tokens") {
                return (
                    StatusCode::OK,
                    [("content-type", "application/json")],
                    json!({"input_tokens": 42}).to_string(),
                )
                    .into_response();
            }
            let resp = json!({
                "id": "msg_mock",
                "type": "message",
                "role": "assistant",
                "content": [
                    {
                        "type": "thinking",
                        "thinking": "internal [[ORG_A]] must stay",
                        "signature": "sig_raw_[[ORG_A]]"
                    },
                    {
                        "type": "text",
                        "text": "了解: [[ORG_A]] の件"
                    },
                    {
                        "type": "unknown_resp_block",
                        "extra": 123
                    }
                ],
                "unknown_top": "keep_me"
            });
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                resp.to_string(),
            )
                .into_response()
        }
        MockResponseMode::StreamOneByte(bytes) => {
            let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(1024);
            tokio::spawn(async move {
                // Send 1 byte per chunk to stress UTF-8 & SSE boundary rehydration
                for b in bytes {
                    if tx.send(Ok(Bytes::from(vec![b]))).await.is_err() {
                        break;
                    }
                }
            });
            let stream = ReceiverStream::new(rx);
            (
                StatusCode::OK,
                [("content-type", "text/event-stream; charset=utf-8")],
                Body::from_stream(stream),
            )
                .into_response()
        }
        MockResponseMode::ErrorStatus(code, body_str, extra_hdr) => {
            let status = StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut resp_hdrs = HeaderMap::new();
            resp_hdrs.insert("content-type", "application/json".parse().unwrap());
            if let Some((hk, hv)) = extra_hdr {
                if let (Ok(hn), Ok(hval)) = (
                    axum::http::HeaderName::from_bytes(hk.as_bytes()),
                    axum::http::HeaderValue::from_str(&hv),
                ) {
                    resp_hdrs.insert(hn, hval);
                }
            }
            (status, resp_hdrs, body_str).into_response()
        }
    }
}

async fn spawn_mock_upstream() -> (String, Arc<MockUpstreamState>, tokio::task::JoinHandle<()>) {
    let st = Arc::new(MockUpstreamState::default());
    let app = Router::new()
        .route("/v1/messages", post(mock_upstream_handler))
        .route("/v1/messages/count_tokens", post(mock_upstream_handler))
        .with_state(st.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://127.0.0.1:{port}"), st, h)
}

async fn spawn_proxy_server(
    upstream_url: String,
    dict: Vec<DictEntry>,
) -> (String, tokio::task::JoinHandle<()>) {
    let cfg = SykiGateConfig {
        preset: FilterPreset::Strict,
        enable_layer2: false,
        anthropic_upstream_url: upstream_url,
        custom_dictionary: dict,
        ..Default::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = AppState::new(cfg, port, "proxy-tok".to_string(), None);
    let app = build_router(state);
    let h = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://127.0.0.1:{port}"), h)
}

#[tokio::test]
async fn test_1_2_6_8_unknown_thinking_tool_use_and_nonstream_errors() {
    let (up_url, up_st, up_h) = spawn_mock_upstream().await;
    let dict = vec![
        DictEntry {
            term: "株式会社アルファ".into(),
            category: Category::Org,
        },
        DictEntry {
            term: "秘密プロジェクト".into(),
            category: Category::Project,
        },
    ];
    let (proxy_url, proxy_h) = spawn_proxy_server(up_url, dict).await;
    let client = reqwest::Client::new();

    // Test 1 & 2 & 6 & 8(stream:false): unknown fields/blocks, beta header, thinking/signature invariance, tool_use.input remasking
    let req_body = json!({
        "model": "claude-sonnet-4-5",
        "max_tokens": 100,
        "stream": false,
        "unknown_top_field": { "z": 1, "a": 2 },
        "system": [
            { "type": "text", "text": "システム: 株式会社アルファ", "cache_control": { "type": "ephemeral" } },
            { "type": "unknown_sys_block", "raw": "keep" }
        ],
        "messages": [
            {
                "role": "assistant",
                "content": [
                    {
                        "type": "thinking",
                        "thinking": "株式会社アルファはそのまま",
                        "signature": "sig_株式会社アルファ"
                    },
                    {
                        "type": "redacted_thinking",
                        "data": "opaque_株式会社アルファ"
                    },
                    {
                        "type": "tool_use",
                        "id": "t1",
                        "name": "Edit",
                        "input": {
                            "old_string": "秘密プロジェクトの詳細",
                            "nested": ["株式会社アルファ"]
                        }
                    },
                    {
                        "type": "unknown_msg_block",
                        "payload": "untouched"
                    }
                ]
            }
        ]
    });

    let resp = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("x-api-key", "sk-ant-dummy")
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-beta", "interleaved-thinking-2025-05-14")
        .header("X-Syki-Session", "sess-e2e-1")
        .json(&req_body)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let resp_json: Value = resp.json().await.unwrap();

    // Check recorded upstream request
    let rec = up_st.recorded.lock().unwrap().pop().unwrap();
    assert_eq!(
        rec.headers.get("anthropic-beta").map(|s| s.as_str()),
        Some("interleaved-thinking-2025-05-14")
    );
    assert_eq!(
        rec.headers.get("accept-encoding").map(|s| s.as_str()),
        Some("identity")
    );
    assert!(!rec.headers.contains_key("x-syki-session"));
    assert_eq!(rec.json_body["unknown_top_field"], json!({ "z": 1, "a": 2 }));
    assert_eq!(rec.json_body["system"][1]["type"], "unknown_sys_block");
    assert_eq!(rec.json_body["system"][0]["text"], "システム: [[ORG_A]]");
    // thinking / redacted_thinking / signature untouched outbound
    assert_eq!(
        rec.json_body["messages"][0]["content"][0]["thinking"],
        "株式会社アルファはそのまま"
    );
    assert_eq!(
        rec.json_body["messages"][0]["content"][0]["signature"],
        "sig_株式会社アルファ"
    );
    assert_eq!(
        rec.json_body["messages"][0]["content"][1]["data"],
        "opaque_株式会社アルファ"
    );
    // tool_use.input remasked outbound
    assert_eq!(
        rec.json_body["messages"][0]["content"][2]["input"]["old_string"],
        "[[PRJ_A]]の詳細"
    );
    assert_eq!(
        rec.json_body["messages"][0]["content"][2]["input"]["nested"][0],
        "[[ORG_A]]"
    );
    assert_eq!(
        rec.json_body["messages"][0]["content"][3]["type"],
        "unknown_msg_block"
    );

    // Check inbound non-streaming rehydration & thinking invariance
    assert_eq!(
        resp_json["content"][0]["thinking"],
        "internal [[ORG_A]] must stay"
    );
    assert_eq!(resp_json["content"][0]["signature"], "sig_raw_[[ORG_A]]");
    assert_eq!(resp_json["content"][1]["text"], "了解: 株式会社アルファ の件");
    assert_eq!(resp_json["content"][2]["type"], "unknown_resp_block");
    assert_eq!(resp_json["unknown_top"], "keep_me");

    // Test 8: 429 & 400 error passthrough
    *up_st.next_mode.lock().unwrap() = MockResponseMode::ErrorStatus(
        429,
        r#"{"error":{"type":"rate_limit_error"}}"#.to_string(),
        Some(("retry-after".to_string(), "5".to_string())),
    );
    let r429 = client
        .post(format!("{proxy_url}/v1/messages"))
        .json(&json!({"messages":[]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r429.status(), 429);
    assert_eq!(r429.headers().get("retry-after").unwrap(), "5");
    assert!(r429.text().await.unwrap().contains("rate_limit_error"));

    *up_st.next_mode.lock().unwrap() = MockResponseMode::ErrorStatus(
        400,
        r#"{"error":{"type":"invalid_request_error"}}"#.to_string(),
        None,
    );
    let r400 = client
        .post(format!("{proxy_url}/v1/messages"))
        .json(&json!({"messages":[]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r400.status(), 400);
    assert!(r400.text().await.unwrap().contains("invalid_request_error"));

    proxy_h.abort();
    up_h.abort();
}

#[tokio::test]
async fn test_3_4_sse_1byte_multiblock_and_edit_json_escape() {
    let (up_url, up_st, up_h) = spawn_mock_upstream().await;
    let win_old = "C:\\Users\\dev\\secret\n\"line\"\tcol";
    let dict = vec![
        DictEntry {
            term: "株式会社テスト".into(),
            category: Category::Org,
        },
        DictEntry {
            term: win_old.into(),
            category: Category::Project,
        },
    ];
    let (proxy_url, proxy_h) = spawn_proxy_server(up_url, dict).await;
    let client = reqwest::Client::new();

    // Prepare 1-byte chunked SSE response with interleaved blocks & content_block_stop flush
    let sse_payload = [
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":2,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"Edit\",\"input\":{}}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"keep [[ORG_A]]\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"連絡: [[ORG_\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"old_string\\\":\\\"\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"A]]あいう\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"[[PRJ_\"}}\n\n",
        r#"event: content_block_delta
data: {"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"A]]\"}"}}

"#,
        // Unclosed `[[` right before content_block_stop on index 1 -> must force-flush before stop!
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"末尾[[\"}}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":2}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
    ]
    .join("");
    *up_st.next_mode.lock().unwrap() = MockResponseMode::StreamOneByte(sse_payload.into_bytes());

    let req_body = json!({
        "model": "claude-sonnet-4-5",
        "stream": true,
        "messages": [
            { "role": "user", "content": format!("株式会社テスト と {win_old}") }
        ]
    });

    let resp = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("X-Syki-Session", "sess-sse-1byte")
        .json(&req_body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let mut full_sse = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        full_sse.extend_from_slice(&chunk.unwrap());
    }
    let out_str = String::from_utf8(full_sse).unwrap();

    let mut idx0 = String::new();
    let mut idx1 = String::new();
    let mut idx2 = String::new();
    let mut stop1_pos = None;
    let mut flush_pos = None;

    for (pos, frame) in out_str.split("\n\n").enumerate() {
        if let Some(data) = frame.lines().find_map(|l| l.strip_prefix("data:")) {
            if let Ok(v) = serde_json::from_str::<Value>(data.trim()) {
                if v["type"] == "content_block_delta" {
                    match v["index"].as_u64() {
                        Some(0) => idx0.push_str(v["delta"]["thinking"].as_str().unwrap_or("")),
                        Some(1) => {
                            let t = v["delta"]["text"].as_str().unwrap_or("");
                            if t == "[[" {
                                flush_pos = Some(pos);
                            }
                            idx1.push_str(t);
                        }
                        Some(2) => idx2.push_str(v["delta"]["partial_json"].as_str().unwrap_or("")),
                        _ => {}
                    }
                } else if v["type"] == "content_block_stop" && v["index"] == 1 {
                    stop1_pos = Some(pos);
                }
            }
        }
    }

    assert_eq!(idx0, "keep [[ORG_A]]");
    assert_eq!(idx1, "連絡: 株式会社テストあいう末尾[[");
    assert!(flush_pos.unwrap() < stop1_pos.unwrap(), "tail_buf must flush before content_block_stop");

    let parsed_tool: Value = serde_json::from_str(&idx2).unwrap_or_else(|e| panic!("valid JSON failed ({e}): idx2={idx2:?}"));
    assert_eq!(parsed_tool["old_string"].as_str().unwrap(), win_old);

    proxy_h.abort();
    up_h.abort();
}

#[tokio::test]
async fn test_5_prompt_cache_stability_and_count_tokens_non_polluting() {
    let (up_url, up_st, up_h) = spawn_mock_upstream().await;
    let dict = vec![
        DictEntry { term: "株式会社アルファ".into(), category: Category::Org },
        DictEntry { term: "株式会社ベータ".into(), category: Category::Org },
        DictEntry { term: "株式会社ガンマ".into(), category: Category::Org },
    ];
    let (proxy_url, proxy_h) = spawn_proxy_server(up_url, dict).await;
    let client = reqwest::Client::new();

    // Turn 1: registers 株式会社アルファ -> [[ORG_A]]
    let turn1_msg = json!({ "role": "user", "content": "株式会社アルファについて" });
    let r1 = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("X-Syki-Session", "sess-cache")
        .json(&json!({ "model": "claude-sonnet-4-5", "messages": [turn1_msg] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);

    // count_tokens with unseen 株式会社ベータ: must mask outbound without polluting Vault counter!
    let rc = client
        .post(format!("{proxy_url}/v1/messages/count_tokens"))
        .header("X-Syki-Session", "sess-cache")
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "messages": [{ "role": "user", "content": "株式会社アルファと株式会社ベータ" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rc.status(), 200);

    // Turn 2: past message + new 株式会社ガンマ -> 株式会社ガンマ must get [[ORG_B]] (not [[ORG_C]])
    let r2 = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("X-Syki-Session", "sess-cache")
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "messages": [
                turn1_msg,
                { "role": "user", "content": "株式会社ガンマについて" }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);

    let recs = up_st.recorded.lock().unwrap();
    assert_eq!(recs.len(), 3);
    // count_tokens received no raw PII
    assert!(!recs[1].raw_body.contains("株式会社アルファ"));
    assert!(!recs[1].raw_body.contains("株式会社ベータ"));
    assert_eq!(
        recs[1].json_body["messages"][0]["content"],
        "[[ORG_A]]と[[ORG_B]]"
    );
    // Turn 1 & Turn 2 past message byte-exact stability
    let t1_m0 = serde_json::to_string(&recs[0].json_body["messages"][0]).unwrap();
    let t2_m0 = serde_json::to_string(&recs[2].json_body["messages"][0]).unwrap();
    assert_eq!(t1_m0, t2_m0);
    // Turn 2 new org got [[ORG_B]] because count_tokens did not pollute Vault
    assert_eq!(
        recs[2].json_body["messages"][1]["content"],
        "[[ORG_B]]について"
    );

    proxy_h.abort();
    up_h.abort();
}

#[tokio::test]
async fn test_7_fail_closed_binary_encoding_and_gzip() {
    let (up_url, up_st, up_h) = spawn_mock_upstream().await;
    let dict = vec![DictEntry {
        term: "株式会社秘密".into(),
        category: Category::Org,
    }];
    let (proxy_url, proxy_h) = spawn_proxy_server(up_url, dict).await;
    let client = reqwest::Client::new();

    // Base64 image -> 403
    // Base64 image under default media_policy=block -> replaced with notice text and forwarded (200)
    let r_img = client
        .post(format!("{proxy_url}/v1/messages"))
        .json(&json!({
            "messages": [{
                "role": "user",
                "content": [{ "type": "image", "source": { "type": "base64", "media_type": "image/png", "data": "AAAA" } }]
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_img.status(), 200);
    {
        let rec = up_st.recorded.lock().unwrap().pop().unwrap();
        assert_eq!(rec.json_body["messages"][0]["content"][0]["type"], "text");
        assert!(rec.json_body["messages"][0]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("[メディア除去: image"));
    }

    // Base64 document (PDF) under default media_policy=block -> replaced with notice text and forwarded (200)
    let r_doc = client
        .post(format!("{proxy_url}/v1/messages"))
        .json(&json!({
            "messages": [{
                "role": "user",
                "content": [{ "type": "document", "source": { "type": "base64", "media_type": "application/pdf", "data": "JVBERi0=" } }]
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_doc.status(), 200);
    {
        let rec = up_st.recorded.lock().unwrap().pop().unwrap();
        assert_eq!(rec.json_body["messages"][0]["content"][0]["type"], "text");
        assert!(rec.json_body["messages"][0]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("[メディア除去: document"));
    }

    // multipart/form-data -> 403
    let r_mp = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("content-type", "multipart/form-data; boundary=---abc")
        .body("-----abc--")
        .send()
        .await
        .unwrap();
    assert_eq!(r_mp.status(), 403);

    // Unsupported Content-Encoding: br -> 415
    let r_br = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("content-encoding", "br")
        .body("not-br")
        .send()
        .await
        .unwrap();
    assert_eq!(r_br.status(), 415);

    // Content-Encoding: gzip -> decompressed, inspected, and masked
    let plain = serde_json::to_vec(&json!({
        "messages": [{ "role": "user", "content": "株式会社秘密の件" }]
    }))
    .unwrap();
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&plain).unwrap();
    let gz_bytes = enc.finish().unwrap();

    let r_gz = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("content-type", "application/json")
        .header("content-encoding", "gzip")
        .body(gz_bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(r_gz.status(), 200);

    let recs = up_st.recorded.lock().unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].json_body["messages"][0]["content"], "[[ORG_A]]の件");

    proxy_h.abort();
    up_h.abort();
}

#[tokio::test]
async fn test_9_layer0_block_and_lightweight_routing() {
    use syki_gate_cli::config::RoutingConfig;

    let (up_url, up_st, up_h) = spawn_mock_upstream().await;
    let cfg = SykiGateConfig {
        preset: FilterPreset::Strict,
        enable_layer2: false,
        anthropic_upstream_url: up_url,
        routing: RoutingConfig {
            enabled: true,
            block_on_layer0_secret: true,
            on_layer0_secret: syki_gate_cli::config::Layer0Policy::Block,
            lightweight_model: Some("claude-haiku-4-5-20251001".to_string()),
            offload_no_tools_max_tokens: Some(1024),
            ..Default::default()
        },
        ..Default::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = AppState::new(cfg, port, "route-tok".to_string(), None);
    let mut sse_rx = state.events_tx.subscribe();
    let app = build_router(state);
    let proxy_h = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let proxy_url = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    // 1. Layer 0 secret (URL userinfo + secret query param) -> 403 Anthropic error JSON, 0 upstream requests
    let r_l0 = client
        .post(format!("{proxy_url}/v1/messages"))
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 512,
            "messages": [{
                "role": "user",
                "content": "接続先: https://admin:pw999@api.example.com/v1?api_key=MYSECRET123"
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_l0.status(), 403);
    let err_json: Value = r_l0.json().await.unwrap();
    assert_eq!(err_json["type"], "error");
    assert_eq!(err_json["error"]["type"], "invalid_request_error");
    assert_eq!(up_st.recorded.lock().unwrap().len(), 0, "Layer 0 blocked request must never reach upstream");
    let ev_block: Value = serde_json::from_str(&sse_rx.try_recv().unwrap()).unwrap();
    assert_eq!(ev_block["blocked_reason"], "layer0_secret_detected");

    // 2. Eligible for lightweight routing (no tools, max_tokens <= 1024, no thinking)
    let r_route = client
        .post(format!("{proxy_url}/v1/messages"))
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 512,
            "tools": [],
            "extra_keep": "untouched",
            "messages": [{ "role": "user", "content": "こんにちは" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_route.status(), 200);
    let ev_route: Value = serde_json::from_str(&sse_rx.try_recv().unwrap()).unwrap();
    assert_eq!(ev_route["route_model"], "claude-haiku-4-5-20251001");

    // 3. Has tools -> NOT routed (stays claude-sonnet-4-5)
    let r_tools = client
        .post(format!("{proxy_url}/v1/messages"))
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 512,
            "tools": [{ "name": "Read", "description": "read file", "input_schema": { "type": "object" } }],
            "messages": [{ "role": "user", "content": "読んで" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_tools.status(), 200);
    let _ = sse_rx.try_recv();

    // 4. Has thinking history -> NOT routed (stays claude-sonnet-4-5)
    let r_think = client
        .post(format!("{proxy_url}/v1/messages"))
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 512,
            "messages": [
                { "role": "assistant", "content": [{ "type": "thinking", "thinking": "hmm", "signature": "s" }] },
                { "role": "user", "content": "続けて" }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_think.status(), 200);
    let _ = sse_rx.try_recv();

    // 5. max_tokens > 1024 -> NOT routed (stays claude-sonnet-4-5)
    let r_big = client
        .post(format!("{proxy_url}/v1/messages"))
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 2048,
            "messages": [{ "role": "user", "content": "長文で" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_big.status(), 200);

    let recs = up_st.recorded.lock().unwrap();
    assert_eq!(recs.len(), 4);
    assert_eq!(recs[0].json_body["model"], "claude-haiku-4-5-20251001");
    assert_eq!(recs[0].json_body["extra_keep"], "untouched");
    assert_eq!(recs[1].json_body["model"], "claude-sonnet-4-5");
    assert_eq!(recs[2].json_body["model"], "claude-sonnet-4-5");
    assert_eq!(recs[3].json_body["model"], "claude-sonnet-4-5");

    proxy_h.abort();
    up_h.abort();
}

#[derive(Default)]
struct MockOpenAiState {
    recorded: Mutex<Vec<Value>>,
    mode: Mutex<MockOpenAiMode>,
}

#[derive(Clone)]
enum MockOpenAiMode {
    Json,
    Sse,
    Error500,
}

impl Default for MockOpenAiMode {
    fn default() -> Self {
        Self::Json
    }
}

async fn mock_openai_handler(
    State(st): State<Arc<MockOpenAiState>>,
    body: Bytes,
) -> impl IntoResponse {
    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    st.recorded.lock().unwrap().push(v);

    let mode = st.mode.lock().unwrap().clone();
    match mode {
        MockOpenAiMode::Json => (
            StatusCode::OK,
            [("content-type", "application/json")],
            json!({
                "id": "chatcmpl_local_1",
                "model": "syki-lite",
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": "ローカル応答: 株式会社銀河ソフト" },
                    "finish_reason": "stop"
                }],
                "usage": { "prompt_tokens": 12, "completion_tokens": 8 }
            })
            .to_string(),
        )
            .into_response(),
        MockOpenAiMode::Sse => {
            let sse = [
                "data: {\"id\":\"chatcmpl_sse_1\",\"model\":\"syki-lite\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"こんにちは\"},\"finish_reason\":null}]}\n\n",
                "data: {\"id\":\"chatcmpl_sse_1\",\"model\":\"syki-lite\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"世界\"},\"finish_reason\":null}]}\n\n",
                "data: {\"id\":\"chatcmpl_sse_1\",\"model\":\"syki-lite\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\n",
                "data: [DONE]\n\n",
            ]
            .join("");
            (
                StatusCode::OK,
                [("content-type", "text/event-stream; charset=utf-8")],
                sse,
            )
                .into_response()
        }
        MockOpenAiMode::Error500 => (
            StatusCode::INTERNAL_SERVER_ERROR,
            [("content-type", "application/json")],
            json!({ "error": { "message": "local model OOM" } }).to_string(),
        )
            .into_response(),
    }
}

#[tokio::test]
async fn test_10_phase2b2_local_openai_offload_and_one_way_ratchet() {
    use syki_gate_cli::config::{OffloadTarget, RoutingConfig};

    let (cloud_url, cloud_st, cloud_h) = spawn_mock_upstream().await;

    let oai_st = Arc::new(MockOpenAiState::default());
    let oai_app = Router::new()
        .route("/v1/chat/completions", post(mock_openai_handler))
        .with_state(oai_st.clone());
    let oai_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let oai_port = oai_listener.local_addr().unwrap().port();
    let oai_h = tokio::spawn(async move {
        axum::serve(oai_listener, oai_app).await.unwrap();
    });
    let oai_url = format!("http://127.0.0.1:{oai_port}/v1/chat/completions");

    let cfg = SykiGateConfig {
        preset: FilterPreset::Strict,
        enable_layer2: false,
        anthropic_upstream_url: cloud_url,
        custom_dictionary: vec![DictEntry {
            term: "株式会社銀河ソフト".into(),
            category: Category::Org,
        }],
        routing: RoutingConfig {
            enabled: true,
            block_on_layer0_secret: true,
            on_layer0_secret: syki_gate_cli::config::Layer0Policy::Block,
            offload_target: OffloadTarget::LocalOpenAi,
            lightweight_model: None,
            offload_no_tools_max_tokens: Some(1024),
            local_openai_url: Some(oai_url),
            local_model: Some("syki-lite".to_string()),
        },
        ..Default::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = AppState::new(cfg, port, "local-tok".to_string(), None);
    let mut sse_rx = state.events_tx.subscribe();
    let app = build_router(state);
    let proxy_h = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let proxy_url = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    // 1a. Local offload non-streaming (unmasked raw plaintext sent to local OpenAI)
    let r_json = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("X-Syki-Session", "sess-local-1")
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 512,
            "system": "丁寧な秘書です",
            "messages": [{ "role": "user", "content": "株式会社銀河ソフトの件" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_json.status(), 200);
    let anth_json: Value = r_json.json().await.unwrap();
    assert_eq!(anth_json["type"], "message");
    assert_eq!(anth_json["stop_reason"], "end_turn");
    assert_eq!(anth_json["content"][0]["text"], "ローカル応答: 株式会社銀河ソフト");
    assert_eq!(anth_json["usage"]["input_tokens"], 12);
    assert_eq!(anth_json["usage"]["output_tokens"], 8);

    // Verify local mock received RAW unmasked plaintext
    {
        let oai_recs = oai_st.recorded.lock().unwrap();
        assert_eq!(oai_recs.len(), 1);
        assert_eq!(oai_recs[0]["model"], "syki-lite");
        assert_eq!(oai_recs[0]["messages"][0]["role"], "system");
        assert_eq!(oai_recs[0]["messages"][1]["content"], "株式会社銀河ソフトの件");
    }
    let ev1: Value = serde_json::from_str(&sse_rx.try_recv().unwrap()).unwrap();
    assert_eq!(ev1["route_model"], "syki-lite");
    assert_eq!(ev1["local_only_locked"], true);

    // 1b. Local offload streaming (OpenAI SSE -> strict 6-event Anthropic SSE sequence)
    *oai_st.mode.lock().unwrap() = MockOpenAiMode::Sse;
    let r_sse = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("X-Syki-Session", "sess-local-1")
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 512,
            "stream": true,
            "messages": [{ "role": "user", "content": "挨拶して" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_sse.status(), 200);
    let sse_text = r_sse.text().await.unwrap();
    let events: Vec<&str> = sse_text
        .lines()
        .filter_map(|l| l.strip_prefix("event: "))
        .collect();
    assert_eq!(
        events,
        vec![
            "message_start",
            "content_block_start",
            "content_block_delta",
            "content_block_delta",
            "content_block_stop",
            "message_delta",
            "message_stop"
        ]
    );
    assert!(sse_text.contains("こんにちは"));
    assert!(sse_text.contains("世界"));
    assert!(sse_text.contains("\"stop_reason\":\"end_turn\""));
    let _ = sse_rx.try_recv();

    // 2. One-way ratchet verification on sess-local-1:
    // 2a. Pure text with max_tokens > 1024 -> continues to local (never cloud)
    *oai_st.mode.lock().unwrap() = MockOpenAiMode::Json;
    let r_big_local = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("X-Syki-Session", "sess-local-1")
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 2048,
            "messages": [{ "role": "user", "content": "続き" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_big_local.status(), 200);
    let _ = sse_rx.try_recv();

    // 2b. Tools request on locked session -> 403 Fail-Closed (NEVER reaches cloud)
    let r_locked_block = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("X-Syki-Session", "sess-local-1")
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 512,
            "tools": [{ "name": "Read", "description": "read", "input_schema": { "type": "object" } }],
            "messages": [{ "role": "user", "content": "ツール使って" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_locked_block.status(), 403);
    let block_json: Value = r_locked_block.json().await.unwrap();
    assert_eq!(block_json["error"]["message"], "Session is locked to local-only mode");
    assert_eq!(cloud_st.recorded.lock().unwrap().len(), 0, "Locked session must never touch cloud");
    let _ = sse_rx.try_recv();

    // 3a. Layer 0 secret on fresh local session -> 403 blocked before hitting local or cloud
    let oai_count_before = oai_st.recorded.lock().unwrap().len();
    let r_l0 = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("X-Syki-Session", "sess-fresh-l0")
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 512,
            "messages": [{ "role": "user", "content": "https://u:pw@example.com?token=ABC123" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_l0.status(), 403);
    assert_eq!(oai_st.recorded.lock().unwrap().len(), oai_count_before);
    let _ = sse_rx.try_recv();

    // 3b. Fresh session WITH tools -> bypasses local offload and goes to cloud (masked!)
    let r_cloud = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("X-Syki-Session", "sess-fresh-cloud")
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 512,
            "tools": [{ "name": "Read", "description": "read", "input_schema": { "type": "object" } }],
            "messages": [{ "role": "user", "content": "株式会社銀河ソフトの件" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_cloud.status(), 200);
    {
        let cloud_recs = cloud_st.recorded.lock().unwrap();
        assert_eq!(cloud_recs.len(), 1);
        assert_eq!(cloud_recs[0].json_body["messages"][0]["content"], "[[ORG_A]]の件");
    }
    let _ = sse_rx.try_recv();

    // 4. Local 500 error normalized to Anthropic error JSON
    *oai_st.mode.lock().unwrap() = MockOpenAiMode::Error500;
    let r_err = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("X-Syki-Session", "sess-local-err")
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 512,
            "messages": [{ "role": "user", "content": "エラーテスト" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_err.status(), 500);
    let err_body: Value = r_err.json().await.unwrap();
    assert_eq!(err_body["type"], "error");
    assert_eq!(err_body["error"]["type"], "api_error");
    assert!(err_body["error"]["message"].as_str().unwrap().contains("local model OOM"));

    proxy_h.abort();
    oai_h.abort();
    cloud_h.abort();
}

#[tokio::test]
async fn test_11_p0_p1_ratchet_bypass_schema_thinking_and_sse_error() {
    use syki_gate_cli::config::{OffloadTarget, RoutingConfig};
    use syki_gate_wire::anthropic_to_openai::{
        normalize_local_error_response, OpenAiToAnthropicSse,
    };

    // 1. Unit check for normalize_local_error_response mapping and OpenAiToAnthropicSse error/input_tokens
    let e429 = normalize_local_error_response(429, b"{\"error\":{\"message\":\"slow down\"}}");
    assert_eq!(e429["error"]["type"], "rate_limit_error");
    let e529 = normalize_local_error_response(529, b"overloaded");
    assert_eq!(e529["error"]["type"], "overloaded_error");

    let mut sse_conv = OpenAiToAnthropicSse::new("syki-lite");
    let frames = sse_conv.push_bytes(
        b"data: {\"error\":{\"message\":\"context length exceeded\"}}\n\n",
    );
    let joined = String::from_utf8(frames.concat()).unwrap();
    assert!(joined.contains("event: error"));
    assert!(joined.contains("context length exceeded"));

    let mut sse_usage = OpenAiToAnthropicSse::new("syki-lite");
    let mut u_frames = sse_usage.push_bytes(
        b"data: {\"id\":\"c1\",\"model\":\"syki-lite\",\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":15,\"completion_tokens\":3}}\n\ndata: [DONE]\n\n",
    );
    u_frames.extend(sse_usage.finish());
    let u_str = String::from_utf8(u_frames.concat()).unwrap();
    assert!(u_str.contains("\"input_tokens\":15"));

    // 2. E2E check: header-swap ratchet bypass blocked + top-level thinking skips offload + input_schema & signature masked
    let (cloud_url, cloud_st, cloud_h) = spawn_mock_upstream().await;
    let oai_st = Arc::new(MockOpenAiState::default());
    let oai_app = Router::new()
        .route("/v1/chat/completions", post(mock_openai_handler))
        .with_state(oai_st.clone());
    let oai_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let oai_port = oai_listener.local_addr().unwrap().port();
    let oai_h = tokio::spawn(async move {
        axum::serve(oai_listener, oai_app).await.unwrap();
    });

    let cfg = SykiGateConfig {
        preset: FilterPreset::Strict,
        enable_layer2: false,
        anthropic_upstream_url: cloud_url,
        custom_dictionary: vec![DictEntry {
            term: "株式会社極秘".into(),
            category: Category::Org,
        }],
        routing: RoutingConfig {
            enabled: true,
            block_on_layer0_secret: true,
            on_layer0_secret: syki_gate_cli::config::Layer0Policy::Block,
            offload_target: OffloadTarget::LocalOpenAi,
            lightweight_model: None,
            offload_no_tools_max_tokens: Some(1024),
            local_openai_url: Some(format!("http://127.0.0.1:{oai_port}/v1/chat/completions")),
            local_model: Some("syki-lite".to_string()),
        },
        ..Default::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = AppState::new(cfg, port, "p0-p1-tok".to_string(), None);
    let app = build_router(state);
    let proxy_h = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let proxy_url = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    // 2a. Turn 1 sends raw text to local with X-Syki-Session: sess-A
    let r1 = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("X-Syki-Session", "sess-A")
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 512,
            "system": "SystemPrefix1",
            "messages": [{ "role": "user", "content": "株式会社極秘の件" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);

    // 2b. Turn 2 swaps X-Syki-Session to sess-B (or omits it) with tools -> MUST STILL BE BLOCKED 403 via prefix ledger!
    let r2 = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("X-Syki-Session", "sess-B-spoofed")
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 512,
            "system": "SystemPrefix1",
            "tools": [{ "name": "Read", "description": "r", "input_schema": { "type": "object" } }],
            "messages": [{ "role": "user", "content": "株式会社極秘の件" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 403);
    assert_eq!(cloud_st.recorded.lock().unwrap().len(), 0);

    // 2c. Fresh conversation with top-level thinking: {type: "enabled"} must NOT offload to local;
    //     input_schema text fields & tool_use.input.signature must be masked on cloud path.
    let r3 = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("X-Syki-Session", "sess-thinking-top")
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 512,
            "thinking": { "type": "enabled", "budget_tokens": 256 },
            "tools": [{
                "name": "Lookup",
                "description": "lookup",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "org": { "type": "string", "description": "対象: 株式会社極秘", "default": "株式会社極秘" }
                    }
                }
            }],
            "messages": [
                {
                    "role": "assistant",
                    "content": [{
                        "type": "tool_use",
                        "id": "t1",
                        "name": "Lookup",
                        "input": { "signature": "株式会社極秘" }
                    }]
                },
                { "role": "user", "content": "確認" }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), 200);
    let cloud_recs = cloud_st.recorded.lock().unwrap();
    assert_eq!(cloud_recs.len(), 1);
    assert_eq!(
        cloud_recs[0].json_body["tools"][0]["input_schema"]["properties"]["org"]["description"],
        "対象: [[ORG_A]]"
    );
    assert_eq!(
        cloud_recs[0].json_body["tools"][0]["input_schema"]["properties"]["org"]["default"],
        "[[ORG_A]]"
    );
    assert_eq!(
        cloud_recs[0].json_body["messages"][0]["content"][0]["input"]["signature"],
        "[[ORG_A]]"
    );

    proxy_h.abort();
    oai_h.abort();
    cloud_h.abort();
}

#[tokio::test]
async fn test_dynamic_mode_bypass_pii_keeps_layer0_403() {
    let (up_url, up_st, up_h) = spawn_mock_upstream().await;
    let dict = vec![DictEntry {
        term: "株式会社アルファ".into(),
        category: Category::Org,
    }];
    let cfg = SykiGateConfig {
        preset: FilterPreset::Strict,
        enable_layer2: false,
        allow_bypass_pii: true,
        anthropic_upstream_url: up_url,
        custom_dictionary: dict,
        ..Default::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = AppState::new(cfg, port, "proxy-tok".to_string(), None);
    let app = build_router(state);
    let proxy_h = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let proxy_url = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    // 1. Switch sess-dyn to bypass_pii via POST /v1/mode
    let m_res = client
        .post(format!("{proxy_url}/v1/mode"))
        .header("Authorization", "Bearer proxy-tok")
        .header("X-Syki-Session", "sess-dyn")
        .json(&json!({ "mode": "bypass_pii" }))
        .send()
        .await
        .unwrap();
    assert_eq!(m_res.status(), 200);

    // 2. Non-secret PII passes through unmasked in bypass_pii
    let r1 = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("X-Syki-Session", "sess-dyn")
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 256,
            "messages": [{ "role": "user", "content": "株式会社アルファの件" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    {
        let rec = up_st.recorded.lock().unwrap().pop().unwrap();
        assert_eq!(rec.json_body["messages"][0]["content"], "株式会社アルファの件");
    }

    // 3. Layer 0 secret MUST STILL BE REDACTED even in bypass_pii (default redact mode)
    let r_secret = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("X-Syki-Session", "sess-dyn")
        .header("Authorization", "Bearer oauth-test-token")
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 256,
            "messages": [{ "role": "user", "content": "token=ghp_1234567890abcdef1234567890abcdef1234" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_secret.status(), 200);
    {
        let rec = up_st.recorded.lock().unwrap().pop().unwrap();
        let sent = rec.json_body["messages"][0]["content"].as_str().unwrap();
        assert!(!sent.contains("ghp_1234567890abcdef1234567890abcdef1234"));
        assert!(sent.contains("[秘密除去]"));
        assert_eq!(
            rec.headers.get("authorization").map(|s| s.as_str()),
            Some("Bearer oauth-test-token")
        );
    }

    // 4. Reset to default -> PII masking resumes
    let m_reset = client
        .post(format!("{proxy_url}/v1/mode"))
        .header("Authorization", "Bearer proxy-tok")
        .header("X-Syki-Session", "sess-dyn")
        .json(&json!({ "mode": "default" }))
        .send()
        .await
        .unwrap();
    assert_eq!(m_reset.status(), 200);

    let r2 = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("X-Syki-Session", "sess-dyn")
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 256,
            "messages": [{ "role": "user", "content": "株式会社アルファの件" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    {
        let rec = up_st.recorded.lock().unwrap().pop().unwrap();
        assert_eq!(rec.json_body["messages"][0]["content"], "[[ORG_A]]の件");
    }

    proxy_h.abort();
    up_h.abort();
}
