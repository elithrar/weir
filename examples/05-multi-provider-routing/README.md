# 05 — Multi-Provider Routing (OpenAI, Anthropic, Gemini, Vertex, Bedrock, OpenCode)

Point Codex CLI (or any OpenAI Responses API client) at Weir and route dynamically by `model` name across 6 upstream backends, with automatic wire-format translation and billing attribution via a network-blind telemetry tap.

```sh
weir check --config examples/05-multi-provider-routing/weir.jsonc
weir serve --config examples/05-multi-provider-routing/weir.jsonc

# Route to Anthropic Messages API from an OpenAI Responses client:
OPENAI_BASE_URL=http://127.0.0.1:8787/v1 codex --model claude-sonnet-4-6
```
