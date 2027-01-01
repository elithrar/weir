# 01 — Pass-Through for Codex CLI & Claude Desktop

Zero-loss credential and wire-format pass-through with built-in OTel/Prometheus TTFT and token attribution metrics (`weir_upstream_ttft_ms`, `weir_upstream_tokens_total{auth_source="passthrough"}`).

```sh
weir check --config examples/01-passthrough-codex-claude/weir.jsonc
weir serve --config examples/01-passthrough-codex-claude/weir.jsonc

# Codex CLI (OpenAI Responses API)
OPENAI_BASE_URL=http://127.0.0.1:8787/v1 codex

# Claude Code / Claude Desktop (Anthropic Messages API)
ANTHROPIC_BASE_URL=http://127.0.0.1:8787 claude

# Inspect built-in Prometheus metrics
curl -s http://127.0.0.1:8787/metrics | grep weir_
```
