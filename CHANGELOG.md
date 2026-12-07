# Changelog

## [Unreleased] - P0 Improvements (`feat/feedback-p0`)

### Security & Detection (P0)
- **B25 / R0**: Disabled tokenizer-level truncation (`tokenizer.with_truncation(None)`) in `layer2_ort.rs` so full-length text enters the sliding-window NER pipeline.
- **D1**: Added SessionVault second-pass recall in `vault.rs` so any detected entity in a session is replaced consistently across all subsequent occurrences in the same request and later turns.
- **D3**: Added `max_ner_chars` (default `200_000`) and `on_truncated` (`"warn"` | `"block"`, default `"warn"`) to surface NER truncation via `X-Syki-Truncated: 1` response header or `413 PayloadTooLarge`.
- **B4 / R4**: Added `NormalizedText` (`normalize.rs`) to normalize CRLF/CR to LF and strip trailing whitespace before detection while preserving exact UTF-8 byte offsets in the original text.
- **B1 / R3**: Extended Layer 0 secret detection in `layer0_secret.rs` for `;Password=`, `Pwd=`, Japanese `パスワード` / `暗証番号` (`:=：` and `は`/`が` delimiters), Oracle `user/pass@//host` EZCONNECT, Stripe `sk_live_`, and Slack webhook URLs.
- **B10 / R1**: Extended Layer 1 Japanese phone regex in `layer1_rules.rs` for parenthesized formats, 10-11 digit unseparated `0`-prefixed numbers, dot/space separators, and Unicode hyphens (`U+2010`..=`U+2015`).

### Proxy & Usability (P0)
- **B8 / R8**: Added `forward_authorization` (default `true`) so OAuth/Bearer `authorization` headers pass through to upstream while `cookie` and `proxy-authorization` remain stripped.
- **B12 / B19 / R9**: Added `max_request_bytes` (default `33_554_432` = 32 MB) via `DefaultBodyLimit` and enforced `max_text_bytes` across `detect_all_spans_with_meta` (MCP and proxy paths). Raised `MAX_WORKER_INPUT_BYTES` to 32 MB.
- **B13 / R10**: Added `routing.on_layer0_secret` (`"redact"` | `"block"`, default `"redact"`) so Layer 0 secrets are redacted in-place (`[秘密除去]`) and forwarded without stalling conversations with 403.
- **B14 / R11**: Added `media_policy` (`"block"` | `"pass"` | `"pass_with_warning"`, default `"block"`). In `"block"` mode, `image` and `document` blocks are replaced with descriptive text notices (`[メディア除去: ...]`) so subsequent turns do not fail with 403.
