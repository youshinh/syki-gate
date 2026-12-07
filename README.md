# syki-gate

Local PII masking proxy and MCP server for desktop AI clients.  
Pseudonymizes sensitive entities on-device before requests leave `127.0.0.1`, and rehydrates responses in real time.

---

## Architecture

<img src="img/architecture.svg" alt="syki-gate architecture" width="100%" />

- **Layer 0** — Secrets (`apikey`, `token`, `password`, DB credentials, webhooks): irreversibly redacted (`[秘密除去]`) by default, or blocked (`403`) when `on_layer0_secret = "block"`.
- **Layer 1** — Deterministic rules: custom dictionary, custom regex/column patterns, email, phone, address, ID, financial amounts (including table columns), and bare tokens (`sk-ant-...`, `ghp_...`, `AKIA...`, JWT, PEM).
- **Layer 2** — Local ONNX NER (`syki-filter`, `ort` + `tokenizers`): contextual `ORG`, `PER`, `ADDR`, `ID` across full text length (no 512-token truncation).
- **Session Vault** — Per-session bijective mapping (`Zeroizing<String>`) with same-request / cross-turn recall and real-time SSE rehydration.
- **One-way Ratchet** — Sessions offloaded to a local OpenAI-compatible server are locked local-only.

### Presets & Key Handling

| Preset | Layer 0 | Layer 1 (`ID`/`TEL`/`MAIL`/`KEY`) | Layer 1 (`ADDR`/`FIN`/Dictionary) | Layer 2 (`ORG`/`PER`/`ADDR`/`ID`) |
| :--- | :---: | :---: | :---: | :---: |
| `minimal` | Yes | Yes | No | No |
| `standard` | Yes | Yes | No | No |
| `strict` (default) | Yes | Yes | Yes | Yes |

- **`standard` vs `strict`**: `standard` does not mask person names, organization names, financial amounts, or `custom_dictionary` entries. Use `strict` for full PII protection.
- **Layer 0 vs Layer 1 keys**: `KEY=value` / `Password=...` / URL credentials / Slack webhooks are handled by **Layer 0** (`[秘密除去]`, irreversible). Standalone keys (`sk-ant-...`, `ghp_...`, `AKIA...`, JWT, PEM) are handled by **Layer 1** (`[[KEY_A]]`, reversible).

---

## Model & Quick Start

1. Download the `syki-filter` model files (`model_int8_full.onnx`, `tokenizer.json`, `manifest.json`) from Hugging Face ([youshinh/syki-filter](https://huggingface.co/youshinh/syki-filter)) and place them into `model_dir` (default: `./models/syki-filter`).
   - When `enable_layer2 = true` and `preset = "strict"`, `syki-gate serve` requires `model_dir` and `onnxruntime.dll` (Fail-Closed).
2. Build and run:

```powershell
cargo build --release --bin syki-gate
.\target\release\syki-gate.exe fetch-ort

Copy-Item syki-gate.example.toml syki-gate.toml
.\target\release\syki-gate.exe serve
```

`serve` binds `127.0.0.1:8787` and loads `./syki-gate.toml` automatically when present.

---

## Client Setup

**MCP (`mcp_config.json`)**

Ensure `syki-gate serve` is running before connecting an MCP client.

```json
{
  "mcpServers": {
    "syki-gate": {
      "command": "<path-to-syki-gate>\\target\\release\\syki-gate.exe",
      "args": ["mcp"]
    }
  }
}
```

**Anthropic Proxy (`~/.claude/settings.json`)**

```json
{
  "env": {
    "ANTHROPIC_BASE_URL": "http://127.0.0.1:8787"
  }
}
```

**Status Mod (`plugins/syki-gate-mod`)**

Displays protection status (`ON` / `経路外` / `PII-OFF` / `BLOCKED`) above the prompt and adds `/syki-gate` (metadata-only event pane and `/syki-gate mode`).

```powershell
node --test plugins/syki-gate-mod/tests/register.test.mjs
```

---

## Configuration (`syki-gate.toml`)

```toml
listen = "127.0.0.1:8787"
anthropic_upstream_url = "https://api.anthropic.com"
allowed_upstream_hosts = ["api.anthropic.com"]
allow_insecure_upstream = false
forward_authorization = true
allow_bypass_pii = false
require_proxy_auth = false

max_request_bytes = 33554432 # 32 MB
max_text_bytes = 10485760    # 10 MB
max_ner_chars = 200000
on_truncated = "warn"        # "warn" | "block"
media_policy = "block"       # "block" (replace with notice) | "pass" | "pass_with_warning"
thinking_policy = "keep"     # "keep" | "mask"
xlsx_hidden_rows = "skip"    # "skip" | "include"
reject_hardlinks = true
worker_count = 2

exclude_terms = []
exclude_patterns = []

[routing]
enabled = false
on_layer0_secret = "redact"  # "redact" | "block"
offload_target = "same_wire" # or "local_openai"
```

---

## Workspace

| Crate | Responsibility |
| :--- | :--- |
| `syki-filter-core` | 3-layer PII detection, text normalization, span merge, placeholder engine |
| `syki-gate-core` | Session vault (D1/R7 recall), salted BLAKE3 span cache, SSE rehydrator, IR |
| `syki-gate-engines` | Parallel ONNX worker pool, charset-aware safe file / `.xlsx` extractors |
| `syki-gate-wire` | Anthropic surgical JSON patcher and OpenAI offload converter |
| `syki-gate-cli` | `syki-gate` binary (`serve`, `mcp`, `fetch-ort`) |

---

## License

MIT
