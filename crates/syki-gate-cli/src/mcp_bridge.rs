use crate::config::is_loopback_http_url;
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use std::time::Duration;

fn extract_jsonrpc_id(line: &str) -> Option<Value> {
    let v: Value = serde_json::from_str(line).ok()?;
    let id = v.get("id")?.clone();
    if id.is_null() {
        None
    } else {
        Some(id)
    }
}

fn write_jsonrpc_error<W: Write>(out: &mut W, line: &str, msg: &str) -> Result<(), String> {
    if let Some(id) = extract_jsonrpc_id(line) {
        let err_obj = json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32000,
                "message": msg
            }
        });
        writeln!(out, "{err_obj}").map_err(|e| format!("stdout write error: {e}"))?;
        out.flush().map_err(|e| format!("stdout flush error: {e}"))?;
    }
    Ok(())
}

/// Pure stateless stdio <-> HTTP bridge for MCP.
/// - Validates `base_url` is strictly loopback (`127.0.0.1` / `localhost` / `[::1]`).
/// - Never initializes ONNX Runtime (`ort`).
/// - Logs strictly to `stderr`.
/// - Generates a UUIDv4 `X-Syki-Session` at startup.
/// - Retries once on HTTP 401 by re-reading `session.token` (never auto-starts `serve`).
/// - Produces NO `stdout` output on HTTP 202/204 (e.g. JSON-RPC Notifications).
/// - Returns JSON-RPC `-32000` error to `stdout` on transport/auth failure for requests with `id`.
/// - Exits immediately on `stdin` EOF.
pub fn run_mcp_bridge(base_url: &str, token_path: &Path) -> Result<(), String> {
    if !is_loopback_http_url(base_url) {
        return Err(format!(
            "Refusing non-loopback MCP bridge base_url (Fail-Closed): {base_url}"
        ));
    }

    let session_id = uuid::Uuid::new_v4().to_string();
    let mcp_url = format!("{}/mcp", base_url.trim_end_matches('/'));
    let mut token = read_token(token_path).unwrap_or_default();
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout(Duration::from_secs(60))
        .build();

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out_lock = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                eprintln!("[syki-gate mcp] stdin read error: {e}");
                break;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        match post_mcp(&agent, &mcp_url, &token, &session_id, trimmed) {
            PostOutcome::OkBody(body) => {
                if !body.trim().is_empty() {
                    writeln!(out_lock, "{}", body.trim())
                        .map_err(|e| format!("stdout write error: {e}"))?;
                    out_lock
                        .flush()
                        .map_err(|e| format!("stdout flush error: {e}"))?;
                }
            }
            PostOutcome::AcceptedNoOutput => {}
            PostOutcome::Unauthorized => {
                if let Ok(refreshed) = read_token(token_path) {
                    token = refreshed;
                    match post_mcp(&agent, &mcp_url, &token, &session_id, trimmed) {
                        PostOutcome::OkBody(body) => {
                            if !body.trim().is_empty() {
                                writeln!(out_lock, "{}", body.trim())
                                    .map_err(|e| format!("stdout write error: {e}"))?;
                                out_lock
                                    .flush()
                                    .map_err(|e| format!("stdout flush error: {e}"))?;
                            }
                        }
                        PostOutcome::AcceptedNoOutput => {}
                        PostOutcome::Unauthorized => {
                            let msg = "401 Unauthorized after token reload";
                            eprintln!("[syki-gate mcp] {msg}");
                            write_jsonrpc_error(&mut out_lock, trimmed, msg)?;
                        }
                        PostOutcome::TransportError(err) => {
                            eprintln!("[syki-gate mcp] request failed after retry: {err}");
                            write_jsonrpc_error(&mut out_lock, trimmed, &err)?;
                        }
                    }
                } else {
                    let msg = format!(
                        "401 Unauthorized and failed to read token at {}",
                        token_path.display()
                    );
                    eprintln!("[syki-gate mcp] {msg}");
                    write_jsonrpc_error(&mut out_lock, trimmed, &msg)?;
                }
            }
            PostOutcome::TransportError(err) => {
                eprintln!("[syki-gate mcp] request error: {err}");
                write_jsonrpc_error(&mut out_lock, trimmed, &err)?;
            }
        }
    }

    Ok(())
}

fn read_token(path: &Path) -> Result<String, String> {
    fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .map_err(|e| format!("read {}: {e}", path.display()))
}

enum PostOutcome {
    OkBody(String),
    AcceptedNoOutput,
    Unauthorized,
    TransportError(String),
}

fn post_mcp(
    agent: &ureq::Agent,
    url: &str,
    token: &str,
    session_id: &str,
    body: &str,
) -> PostOutcome {
    let resp = agent
        .post(url)
        .set("Content-Type", "application/json")
        .set("Authorization", &format!("Bearer {token}"))
        .set("X-Syki-Session", session_id)
        .send_string(body);

    match resp {
        Ok(r) => {
            let status = r.status();
            if status == 202 || status == 204 {
                return PostOutcome::AcceptedNoOutput;
            }
            let mut text = String::new();
            if let Err(e) = r.into_reader().take(16 * 1024 * 1024).read_to_string(&mut text) {
                return PostOutcome::TransportError(format!("read response: {e}"));
            }
            PostOutcome::OkBody(text)
        }
        Err(ureq::Error::Status(401, _)) => PostOutcome::Unauthorized,
        Err(ureq::Error::Status(code, r)) => {
            let msg = r.into_string().unwrap_or_default();
            PostOutcome::TransportError(format!("HTTP {code}: {msg}"))
        }
        Err(ureq::Error::Transport(t)) => PostOutcome::TransportError(format!("{t}")),
    }
}
