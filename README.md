# syki-gate

Local PII masking proxy and MCP server for desktop AI clients.  
Pseudonymizes sensitive entities on-device before requests leave `127.0.0.1`, and rehydrates responses in real time.

---

## Architecture

```mermaid
flowchart LR
  Client["Claude / MCP Client"] -->|127.0.0.1:8787| Gate["syki-gate"]
  Gate -->|Layer 0 / 1 / 2| Vault["Session Vault"]
  Gate -->|Masked JSON| Cloud["Anthropic API"]
  Cloud -->|SSE / JSON| Gate
  Gate -->|Local-only Ratchet| Local["Local OpenAI Server"]
```

- **Layer 0** — Secrets (`apikey`, `token`, URL userinfo): blocked (`403`) or irreversibly stripped.
- **Layer 1** — Deterministic rules: custom dictionary, email, phone, address, ID, financial amounts.
- **Layer 2** — Local ONNX NER (`syki-filter`, `ort` + `tokenizers`): contextual `ORG`, `PER`, `LOC`, `ID`.
- **Session Vault** — Per-session bijective mapping (`Zeroizing<String>`) with real-time SSE rehydration.
- **One-way Ratchet** — Sessions offloaded to a local OpenAI-compatible server are locked local-only.

---

## Quick Start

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

**Anthropic Proxy (`~/.claude/settings.json`)**

```json
{
  "env": {
    "ANTHROPIC_BASE_URL": "http://127.0.0.1:8787"
  }
}
```

---

## Workspace

| Crate | Responsibility |
| :--- | :--- |
| `syki-filter-core` | 3-layer PII detection, span merge, placeholder engine |
| `syki-gate-core` | Session vault, salted BLAKE3 span cache, SSE rehydrator, IR |
| `syki-gate-engines` | Dedicated ONNX worker thread, safe file / `.xlsx` extractors |
| `syki-gate-wire` | Anthropic surgical JSON patcher and OpenAI offload converter |
| `syki-gate-cli` | `syki-gate` binary (`serve`, `mcp`, `fetch-ort`) |

---

## License

MIT
