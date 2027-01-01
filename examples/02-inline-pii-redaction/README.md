# 02 — Inline Streaming PII Redaction (Network-Blind)

Runs a `fail_closed` inline Dynamic Worker on both `pre` and streaming `post` stages.
- `http.enabled: false` sets `globalOutbound: null` inside `workerd` (cannot make outbound calls).
- Uses a 64-byte lookahead holdback window to redact SSNs, emails, and `sk-...` tokens split across SSE chunks.

```sh
weir check --config examples/02-inline-pii-redaction/weir.jsonc
weir serve --config examples/02-inline-pii-redaction/weir.jsonc
```
