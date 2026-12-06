# syki::gate (`syki-gate`)

Local-first PII / secret masking MCP server and Anthropic API reverse proxy.

## Architecture

- **`crates/syki-filter-core`**: OS-independent 3-layer PII engine
  - **Layer 0** (`layer0_secret.rs`): Irreversible secret stripping (`apikey`/`token`/`secret`/`password`, URL userinfo, secret query params) -> `[秘密除去]`
  - **Layer 1** (`layer1_rules.rs`): Longest-match custom dictionary + 6 built-in regex categories (`key`, `email`, `address`, `phone`, `fin`, `id`) with path / Git SHA / code-identifier false-positive suppression
  - **Layer 2** (`layer2_ort.rs`): Local ONNX Runtime (`ort` `load-dynamic`) + `tokenizers` sliding-window inference (`MAX_SEQ_LEN=512`, `STRIDE=128`), BIO repair, Japanese honorific trimming, `manifest.json` SHA-256 verification
  - **Merge & Placeholder** (`merge.rs`, `placeholder.rs`): Layer 0 > 1 > 2 priority merge, `is_char_boundary` Fail-Closed check, collision-skipping placeholder generation (`[[ORG_A]]` / `__SYKI_ORG_01__`)
- **`crates/syki-gate-core`**: Session-isolated `SessionVault` (`Zeroizing<String>`, Idle TTL, LRU), salted `blake3` `SpanCache` (stores spans only), `SseRehydrator` (incremental UTF-8 + per-`content_block` index buffer + JSON-escaped `input_json_delta` restoration), attachment policy & IR
- **`crates/syki-gate-engines`**: Dedicated synchronous `ort::Session` worker thread (`intra_op=4, inter_op=1`) + safe file / `.xlsx` (`SheetVisible::Visible` only, NTFS ADS & symlink/junction Fail-Closed) extractors
- **`crates/syki-gate-wire`**: Wire-level JSON surgical patcher (`serde_json` `preserve_order`) for Anthropic `/v1/messages` & `/v1/messages/count_tokens`
- **`crates/syki-gate-cli`**: Single binary `syki-gate` (`serve`, `mcp`, `fetch-ort`)

## Quick Start (Windows)

### 1. Build & Fetch ONNX Runtime

```powershell
cargo build --release --bin syki-gate
.\target\release\syki-gate.exe fetch-ort
```

### 2. Configure & Start Daemon

```powershell
Copy-Item syki-gate.example.toml syki-gate.toml
# Edit syki-gate.toml to set `model_dir` and `allowed_roots`
.\target\release\syki-gate.exe serve
```

> `serve` automatically loads `./syki-gate.toml` when `--config` is omitted, or accepts `--config <path>`.

Verify health:

```powershell
curl http://127.0.0.1:8787/health
```

### 3. Connect Antigravity / MCP Clients

Add to `mcp_config.json` (`mcpServers`):

```json
{
  "mcpServers": {
    "syki-gate": {
      "command": "C:\\Users\\yoush\\Documents\\syki-gate\\target\\release\\syki-gate.exe",
      "args": ["mcp"]
    }
  }
}
```

### 4. Connect Claude Code / Anthropic Clients

Add to `~/.claude/settings.json`:

```json
{
  "env": {
    "ANTHROPIC_BASE_URL": "http://127.0.0.1:8787"
  }
}
```

## Security Guarantees

- **Loopback-only & DNS Rebinding Guard**: `127.0.0.1:8787` binding with strict `Host` and `Origin` header validation (403 on mismatch).
- **Token Protection**: `%LOCALAPPDATA%\syki-gate\session.token` written atomically with current-user-only Win32 ACL (`PROTECTED_DACL_SECURITY_INFORMATION`).
- **DLL Hardening**: `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)` + `SetDllDirectoryW("")` + SHA-256 verification before loading `onnxruntime.dll`.
- **Fail-Closed Wire Proxy**: Base64 `image`/`document` blocks and `multipart/form-data` return `403`; unsupported `Content-Encoding` returns `415`; `thinking`/`redacted_thinking`/`signature` and unknown fields/blocks pass through unmodified.

## Testing

```powershell
cargo test --workspace
```
