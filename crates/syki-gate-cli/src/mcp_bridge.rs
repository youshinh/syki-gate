use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::Path;

/// Pure stateless stdio <-> HTTP bridge for MCP.
/// - Never initializes ONNX Runtime (`ort`).
/// - Logs strictly to `stderr`.
/// - Generates a UUIDv4 `X-Syki-Session` at startup.
/// - Retries once on HTTP 401 by re-reading `session.token` (never auto-starts `serve`).
/// - Produces NO `stdout` output on HTTP 202/204 (e.g. JSON-RPC Notifications).
/// - Exits immediately on `stdin` EOF.
pub fn run_mcp_bridge(base_url: &str, token_path: &Path) -> Result<(), String> {
    let session_id = uuid::Uuid::new_v4().to_string();
    let mcp_url = format!("{}/mcp", base_url.trim_end_matches('/'));
    let mut token = read_token(token_path).unwrap_or_default();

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

        match post_mcp(&mcp_url, &token, &session_id, trimmed) {
            PostOutcome::OkBody(body) => {
                if !body.trim().is_empty() {
                    writeln!(out_lock, "{}", body.trim())
                        .map_err(|e| format!("stdout write error: {e}"))?;
                    out_lock
                        .flush()
                        .map_err(|e| format!("stdout flush error: {e}"))?;
                }
            }
            PostOutcome::AcceptedNoOutput => {
                // HTTP 202/204 for JSON-RPC notifications: emit nothing to stdout
            }
            PostOutcome::Unauthorized => {
                // Retry once by re-reading session.token
                if let Ok(refreshed) = read_token(token_path) {
                    token = refreshed;
                    match post_mcp(&mcp_url, &token, &session_id, trimmed) {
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
                            eprintln!("[syki-gate mcp] 401 Unauthorized after token reload");
                        }
                        PostOutcome::TransportError(err) => {
                            eprintln!("[syki-gate mcp] request failed after retry: {err}");
                        }
                    }
                } else {
                    eprintln!(
                        "[syki-gate mcp] 401 Unauthorized and failed to read token at {}",
                        token_path.display()
                    );
                }
            }
            PostOutcome::TransportError(err) => {
                eprintln!("[syki-gate mcp] request error: {err}");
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

fn post_mcp(url: &str, token: &str, session_id: &str, body: &str) -> PostOutcome {
    let resp = ureq::post(url)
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
            if let Err(e) = r.into_reader().read_to_string(&mut text) {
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
