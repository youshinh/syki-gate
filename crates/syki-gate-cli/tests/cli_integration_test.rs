use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use syki_filter_core::FilterPreset;
use syki_gate_cli::config::SykiGateConfig;
use syki_gate_cli::server::{build_router, AppState};
use tempfile::TempDir;

async fn spawn_test_server(cfg: SykiGateConfig, token: &str) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = AppState::new(cfg, port, token.to_string(), None);
    let app = build_router(state);
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (port, handle)
}

#[tokio::test]
async fn test_host_origin_403_and_unauth_401_and_notification_202() {
    let dir = TempDir::new().unwrap();
    let allowed_file = dir.path().join("doc.txt");
    fs::write(&allowed_file, "APIキー sk-secret1234567890123 を含む").unwrap();

    let cfg = SykiGateConfig {
        preset: FilterPreset::Minimal,
        allowed_roots: vec![dir.path().to_path_buf()],
        ..Default::default()
    };
    let token = "test-secret-token-xyz";
    let (port, handle) = spawn_test_server(cfg, token).await;
    let base = format!("http://127.0.0.1:{port}");

    // Run blocking ureq calls inside spawn_blocking
    let res = tokio::task::spawn_blocking(move || {
        // 1. Invalid Host -> 403 Forbidden
        let r_host = ureq::get(&format!("{base}/health"))
            .set("Host", "evil.example.com:8787")
            .call();
        assert!(matches!(r_host, Err(ureq::Error::Status(403, _))));

        // 2. Invalid Origin -> 403 Forbidden
        let r_origin = ureq::get(&format!("{base}/health"))
            .set("Origin", "https://evil.example.com")
            .call();
        assert!(matches!(r_origin, Err(ureq::Error::Status(403, _))));

        // 3. Unauthenticated /mcp -> 401 Unauthorized
        let r_unauth = ureq::post(&format!("{base}/mcp"))
            .set("Content-Type", "application/json")
            .send_string(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
        assert!(matches!(r_unauth, Err(ureq::Error::Status(401, _))));

        // 4. Unauthenticated /v1/events and /v1/events/recent -> 401 Unauthorized
        let r_sse_unauth = ureq::get(&format!("{base}/v1/events")).call();
        assert!(matches!(r_sse_unauth, Err(ureq::Error::Status(401, _))));
        let r_recent_unauth = ureq::get(&format!("{base}/v1/events/recent")).call();
        assert!(matches!(r_recent_unauth, Err(ureq::Error::Status(401, _))));

        // 5. Notification (no `id`) -> 202 Accepted with empty body
        let r_notif = ureq::post(&format!("{base}/mcp"))
            .set("Authorization", &format!("Bearer {token}"))
            .set("X-Syki-Session", "sess-notif")
            .set("Content-Type", "application/json")
            .send_string(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .unwrap();
        assert_eq!(r_notif.status(), 202);
        let body = r_notif.into_string().unwrap();
        assert!(body.is_empty());

        // 6. gate_safe_read allowed file -> masked
        let req_read = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "gate_safe_read",
                "arguments": {
                    "path": allowed_file.to_string_lossy(),
                    "preset": "minimal"
                }
            }
        });
        let r_read = ureq::post(&format!("{base}/mcp"))
            .set("Authorization", &format!("Bearer {token}"))
            .set("X-Syki-Session", "sess-read")
            .set("Content-Type", "application/json")
            .send_string(&req_read.to_string())
            .unwrap();
        assert_eq!(r_read.status(), 200);
        let v: Value = serde_json::from_str(&r_read.into_string().unwrap()).unwrap();
        let text = v["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("[[KEY_A]]"));
        assert!(!text.contains("sk-secret1234567890123"));

        // 7. Authenticated /v1/events/recent -> 200 OK with metadata only (no raw secret)
        let r_recent = ureq::get(&format!("{base}/v1/events/recent"))
            .set("Authorization", &format!("Bearer {token}"))
            .call()
            .unwrap();
        assert_eq!(r_recent.status(), 200);
        let recent_body = r_recent.into_string().unwrap();
        assert!(!recent_body.contains("sk-secret1234567890123"));
        let recent_json: Value = serde_json::from_str(&recent_body).unwrap();
        let events = recent_json["events"].as_array().unwrap();
        assert!(!events.is_empty());
        assert_eq!(events[0]["tool"], "gate_safe_read");
        assert_eq!(events[0]["hit_count"], 1);
    })
    .await;

    res.unwrap();
    handle.abort();
}

#[tokio::test]
async fn test_mcp_bridge_notification_silent_stdout_and_eof_exit() {
    let dir = TempDir::new().unwrap();
    let tok_path = dir.path().join("session.token");
    let token = "bridge-test-token-123";
    fs::write(&tok_path, token).unwrap();

    let cfg = SykiGateConfig {
        preset: FilterPreset::Minimal,
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(cfg, token).await;
    let url = format!("http://127.0.0.1:{port}");

    let bin = env!("CARGO_BIN_EXE_syki-gate");
    let mut child = Command::new(bin)
        .args(["mcp", "--url", &url, "--token-path"])
        .arg(&tok_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn syki-gate mcp");

    {
        let mut stdin = child.stdin.take().unwrap();
        // Send 1 notification (expects NO stdout) + 1 initialize request (expects 1 line stdout)
        writeln!(stdin, r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#).unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize"}}"#).unwrap();
        stdin.flush().unwrap();
        // Drop stdin -> EOF -> bridge must exit immediately
    }

    let output = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap())
        .await
        .unwrap();
    assert!(output.status.success(), "mcp bridge exited with {:?}", output.status);
    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout_str.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 1, "Expected exactly 1 stdout line (no output for 202 notification), got: {stdout_str}");
    let resp: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(resp["id"], 1);
    assert_eq!(resp["result"]["serverInfo"]["name"], "syki-gate");

    handle.abort();
}

#[tokio::test]
async fn test_gate_safe_read_rejects_mask_false_and_loopback_validation() {
    use syki_gate_cli::config::is_loopback_http_url;

    assert!(is_loopback_http_url("http://127.0.0.1:8080/v1/chat/completions"));
    assert!(is_loopback_http_url("http://localhost:8787"));
    assert!(is_loopback_http_url("http://[::1]:8080/v1"));
    assert!(!is_loopback_http_url("https://127.0.0.1:8080/v1"));
    assert!(!is_loopback_http_url("http://192.168.1.10:8080/v1"));
    assert!(!is_loopback_http_url("http://evil.example.com"));

    let dir = TempDir::new().unwrap();
    let allowed_file = dir.path().join("doc.txt");
    fs::write(&allowed_file, "hello").unwrap();

    let cfg = SykiGateConfig {
        preset: FilterPreset::Minimal,
        allowed_roots: vec![dir.path().to_path_buf()],
        ..Default::default()
    };
    let token = "tok-safe-read-test";
    let (port, handle) = spawn_test_server(cfg, token).await;
    let base = format!("http://127.0.0.1:{port}");

    tokio::task::spawn_blocking(move || {
        let req_bad = json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "gate_safe_read",
                "arguments": {
                    "path": allowed_file.to_string_lossy(),
                    "mask": false
                }
            }
        });
        let r = ureq::post(&format!("{base}/mcp"))
            .set("Authorization", &format!("Bearer {token}"))
            .set("Content-Type", "application/json")
            .send_string(&req_bad.to_string())
            .unwrap();
        let v: Value = serde_json::from_str(&r.into_string().unwrap()).unwrap();
        assert_eq!(v["error"]["code"], -32602);
    })
    .await
    .unwrap();

    handle.abort();
}

#[tokio::test]
async fn test_v1_mode_and_mcp_gate_set_mode() {
    let cfg = SykiGateConfig {
        preset: FilterPreset::Standard,
        enable_layer2: false,
        allow_bypass_pii: true,
        ..Default::default()
    };
    let token = "tok-mode-test";
    let (port, handle) = spawn_test_server(cfg, token).await;
    let base = format!("http://127.0.0.1:{port}");

    tokio::task::spawn_blocking(move || {
        // 1. Unauthenticated POST /v1/mode -> 401
        let unauth = ureq::post(&format!("{base}/v1/mode"))
            .set("Content-Type", "application/json")
            .send_string(r#"{"mode":"bypass_pii"}"#);
        assert!(matches!(unauth, Err(ureq::Error::Status(401, _))));

        // 2. Invalid mode -> 400
        let bad = ureq::post(&format!("{base}/v1/mode"))
            .set("Authorization", &format!("Bearer {token}"))
            .set("Content-Type", "application/json")
            .send_string(r#"{"mode":"bogus"}"#);
        assert!(matches!(bad, Err(ureq::Error::Status(400, _))));

        // 3. Valid POST /v1/mode bypass_pii -> 200
        let ok = ureq::post(&format!("{base}/v1/mode"))
            .set("Authorization", &format!("Bearer {token}"))
            .set("X-Syki-Session", "sess-mode-1")
            .set("Content-Type", "application/json")
            .send_string(r#"{"mode":"bypass_pii"}"#)
            .unwrap();
        assert_eq!(ok.status(), 200);
        let ok_json: Value = serde_json::from_str(&ok.into_string().unwrap()).unwrap();
        assert_eq!(ok_json["mode"], "bypass_pii");
        assert_eq!(ok_json["layer0_enforced"], true);

        // 4. Recent events contains mode metadata
        let rec = ureq::get(&format!("{base}/v1/events/recent"))
            .set("Authorization", &format!("Bearer {token}"))
            .call()
            .unwrap();
        let rec_json: Value = serde_json::from_str(&rec.into_string().unwrap()).unwrap();
        assert_eq!(rec_json["events"][0]["mode"], "bypass_pii");

        // 5. In bypass_pii, email (Layer 1) is NOT masked, but Layer 0 secret IS still masked/detected
        let mask_bypass = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "gate_mask",
                "arguments": {
                    "text": "contact alice@example.com token=ghp_1234567890abcdef1234567890abcdef1234"
                }
            }
        });
        let r_bypass = ureq::post(&format!("{base}/mcp"))
            .set("Authorization", &format!("Bearer {token}"))
            .set("X-Syki-Session", "sess-mode-1")
            .set("Content-Type", "application/json")
            .send_string(&mask_bypass.to_string())
            .unwrap();
        let v_bypass: Value = serde_json::from_str(&r_bypass.into_string().unwrap()).unwrap();
        let inner_bypass: Value =
            serde_json::from_str(v_bypass["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let masked_bypass = inner_bypass["masked_text"].as_str().unwrap();
        assert!(masked_bypass.contains("alice@example.com"));
        assert!(!masked_bypass.contains("ghp_1234567890abcdef"));

        // 6. Switch back to standard via MCP gate_set_mode -> email IS masked again
        let set_std = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "gate_set_mode",
                "arguments": { "mode": "standard" }
            }
        });
        let r_set = ureq::post(&format!("{base}/mcp"))
            .set("Authorization", &format!("Bearer {token}"))
            .set("X-Syki-Session", "sess-mode-1")
            .set("Content-Type", "application/json")
            .send_string(&set_std.to_string())
            .unwrap();
        assert_eq!(r_set.status(), 200);

        let r_std = ureq::post(&format!("{base}/mcp"))
            .set("Authorization", &format!("Bearer {token}"))
            .set("X-Syki-Session", "sess-mode-1")
            .set("Content-Type", "application/json")
            .send_string(&mask_bypass.to_string())
            .unwrap();
        let v_std: Value = serde_json::from_str(&r_std.into_string().unwrap()).unwrap();
        let inner_std: Value =
            serde_json::from_str(v_std["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let masked_std = inner_std["masked_text"].as_str().unwrap();
        assert!(!masked_std.contains("alice@example.com"));
    })
    .await
    .unwrap();

    handle.abort();
}
