# Changelog

## [0.4.2] - 2026-12-08

### Fixes & Improvements (from v0.4.1 Re-Evaluation Feedback)
- **Exclude Containment (P0)**: Changed `filter_excluded_spans` so a detected span is excluded **only** when its edge-trimmed range (ignoring leading/trailing whitespace and punctuation) is completely contained within an `exclude_terms` or `exclude_patterns` occurrence. Entities containing an excluded term (e.g. `オーク建材株式会社`, `メープル 花子`, `巾木 健太`, `東京都江東区笠木町1-2-3`, `FL12-OAK-NA商事株式会社`) are now preserved and masked in full, while sub-spans/edge-punctuated spans (`木` in `笠木`, `縁` in `廻り縁`, `5905` in `JIS A 5905`, `框。`, `オーク`) remain excluded.
- **D4 Custom Category Names**: Propagated `custom_category` from `[[custom_patterns]]` through `DetectedSpan`, `PlaceholderFormat`, `SessionVault`, `EphemeralOverlay`, proxy stats, and MCP responses/events so custom categories (e.g. `"tech"`, `"drawing"`) produce dedicated placeholders (`[[TECH_A]]`, `[[DRAWING_A]]`) and preserve the configured category name instead of falling back to `"custom"`.
- **M3 (Full-Width & IDN Email)**: Extended `re_email` to detect full-width email addresses (`ｔａｎａｋａ＠ｅｘａｍｐｌｅ．ｃｏ．ｊｐ`) and internationalized domain names (`user@例え.jp`) without absorbing trailing Japanese particles.
- **M1 (Multi-Instance Token Isolation)**: Added `--token-path` (and `SYKI_TOKEN_PATH` env var) to `syki-gate serve` (and `SYKI_TOKEN_PATH` fallback to `mcp`) so concurrent `serve` instances no longer overwrite each other's `session.token`.
- **U4 / U5 (Release Packaging)**: Bundled `plugins/syki-gate-mod` into the Windows release archive in `.github/workflows/release.yml`, and documented `worker_count` / `exclude_terms` / `on_layer0_secret` in `syki-gate.example.toml`.

## [0.4.1] - 2026-12-07

### Fixes & Performance (from v0.4.0 Re-Evaluation Feedback)
- **N1 (Regression)**: Required at least one digit in `re_fin_labeled` so CSV headers like `単価,品番` no longer match `,` as a financial span.
- **N2 (B5)**: Changed `exclude_terms` filtering from exact span equality to merged byte-interval overlap matching so partial/extended NER spans (e.g. `木` inside `笠木`, `框。` vs `框`, `5905` inside `JIS A 5905`) are excluded cleanly.
- **R17 (Performance)**: Gated B17 enumeration fallback on prose/list cues or existing multi-entity lines with digit/symbol cell filtering and per-document deduplication (eliminating redundant ONNX calls on large CSVs), added chunk-level `SpanCache` (`compute_l2_chunk_key`) for >16 KB texts, tuned `STRIDE` (`64`), `intra_threads` (`2`), and `worker_count` (`4`).
- **N4 / U1 / U3**: Propagated `truncated` and `warning` metadata to MCP `gate_scan`, `gate_mask`, and `gate_safe_read` responses and detailed events, and added `session_id` to events for `/v1/events/recent?session=...` filtering.
- **N7**: `fetch-ort` now checks existing `onnxruntime.dll` / `onnxruntime_providers_shared.dll` SHA-256 hashes and skips downloading/overwriting when already up to date.

## [0.4.0] - 2026-12-07

### P0: Core Leakage Prevention & Proxy Continuity
- **B25 / R0**: Disabled tokenizer truncation (`tokenizer.with_truncation(None)`) in `layer2_ort.rs` so full-length text enters the sliding-window NER pipeline.
- **D1**: Added SessionVault second-pass recall in `vault.rs` so detected entities are consistently replaced across the full request and subsequent turns.
- **D3**: Added `max_ner_chars` (default `200_000`) and `on_truncated` (`"warn"` | `"block"`, default `"warn"`) with `X-Syki-Truncated: 1` response header.
- **B8 / R8**: Added `forward_authorization` (default `true`) for OAuth/Bearer header passthrough while keeping `cookie` and `proxy-authorization` stripped.
- **B12 / B19 / R9**: Added `max_request_bytes` (default 32 MB) via `DefaultBodyLimit` and enforced `max_text_bytes` across both MCP and proxy paths.
- **B13 / R10**: Added `routing.on_layer0_secret` (`"redact"` | `"block"`, default `"redact"`) to redact Layer 0 secrets in-place without stalling sessions with 403.
- **B14 / R11**: Added `media_policy` (`"block"` | `"pass"` | `"pass_with_warning"`, default `"block"`). In `"block"` mode, media blocks are replaced with descriptive text notices so conversations continue cleanly.
- **B4 / R4**: Added `NormalizedText` (`normalize.rs`) for CRLF/CR-to-LF and trailing whitespace normalization with exact UTF-8 byte-offset reverse mapping.
- **B1 / R3**: Extended Layer 0 secret detection (`;Password=`, `Pwd=`, Japanese `パスワード`/`暗証番号`, Oracle `user/pass@//host`, Stripe `sk_live_`, Slack webhooks).
- **B10 / R1**: Extended Layer 1 Japanese phone rules (parenthesized, unseparated 10-11 digits, dot/space separators, Unicode hyphens `U+2010`..=`U+2015`).

### P1: Precision, Custom Rules & Observability
- **B11 / R2**: Extended Layer 1 financial detection (`$`, `ドル`, `@`, mixed kanji numerals like `1億2千万円`, labeled prices, and CSV/TSV/Markdown/SQL table columns) and prioritized `Fin` before `Address`.
- **B2 / B3 / R6**: Coalesced contiguous Layer 2 `ID` subwords, added address trailing particle trimming, and added corporate prefix/suffix rules (`(株)`, `カ）`, etc.) for **B6**.
- **B5 / I4 / D4**: Added `exclude_terms`, `exclude_patterns`, and `custom_patterns` (regex + category + table column targeting).
- **B16 / R7**: Added normalized variant matching in `SessionVault` (whitespace, casing, full-width alphanumeric, honorifics).
- **B17**: Added list-enumeration fallback inference in `layer2_ort.rs` for comma/ideographic-comma lists.
- **U1 / U4 / U5 (B26)**: Added detailed metadata breakdown (`category_counts`, `tokens`, `spans`) to events, `last_proxy_at` in `/health`, and updated `plugins/syki-gate-mod` for out-of-route detection (`経路外`) and Mods API compatibility.

### P2 & P3: Security Hardening, File Support & Protocol Polish
- **I1 / I2 / I9**: Added `allow_bypass_pii` (default `false`), `validate_startup()` enforcing HTTPS and `allowed_upstream_hosts` (default `["api.anthropic.com"]`, override `allow_insecure_upstream`), and `require_proxy_auth` (default `false`).
- **B18 / B9**: Added explicit `-32004 session expired` error on evicted/expired `unmask` and corrected `missing_tokens` vs `unused_tokens`.
- **B15 / B21 / B22**: Added UTF-8/UTF-16/Shift_JIS auto-detection, `xlsx_hidden_rows` (`"skip"` | `"include"`, default `"skip"`), and `reject_hardlinks` (default `true`).
- **B20 / B23**: Rehydrated upstream error JSON bodies (`error.message`) and added `thinking_policy` (`"keep"` | `"mask"`, default `"keep"`).
- **U2 / U3 / U6**: Added `enable_preview_api` (`GET /v1/events/{id}/preview`), `source`/`session` filtering on `/v1/events/recent`, and optional `enable_rehydrate_events` SSE markers.
- **R17 / R18**: Added parallel ONNX worker pool (`worker_count = 2` default) with newline-boundary chunking for >16 KB texts, and updated `README.md`.
- **B7 / B24**: Prioritized NuGet URL in `fetch-ort`, added JSON-RPC batch support, `"text must be a string"` type error, and `[::1]` loopback host/origin support.
