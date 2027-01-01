<p align="center">
  <img src="./assets/weir.svg" alt="weir" width="136" />
</p>

A local, self-hostable LLM gateway written in [Blood](https://github.com/anomalyco/blood) with dynamic interception hooks running in isolated [workerd](https://github.com/cloudflare/workerd) V8 isolates.

## What is Weir?

Most AI gateways force a tradeoff: either hardcode guardrails into a monolithic proxy, or bolt on slow external webhooks. **Weir** keeps the core proxy fast and pass-through-first—point Codex CLI, Claude Desktop, or OpenCode straight at it with your existing credentials—while running hot-reloadable JS/TS interceptors on `auth`, `pre`, and streaming `post` stages via `workerd`'s `WorkerLoader`.

- **Inline & tap hooks:** Redact or reject streaming tokens inline (`fail_closed` or `fail_open`), or tee traffic out-of-band to OLAP sinks and classifiers like Cloudflare Clef with zero TTFT tax.
- **Explicit capabilities:** Every interceptor ships a JSONC manifest (`telemetry`, `mutate`, `http`, `crypto`). Default is deny-all.
- **Built-in OTel:** Every hook is automatically wrapped in latency histograms showing exact TTFT and per-chunk overhead.

## Quick start

```sh
weir check --config examples/02-inline-pii-redaction/weir.jsonc
weir serve --config examples/02-inline-pii-redaction/weir.jsonc

OPENAI_BASE_URL=http://127.0.0.1:8787/v1 codex
```

See [`examples/`](./examples) or [weir.questionable.services](https://weir.questionable.services) for docs and self-contained configs.

## _Weir_?

A weir is a dam or hydraulic control: designed to allow water to pass in a controlled manner vs a traditional storage dam.

It felt appropriate: _weir_ allows tokens to flow, but in a controlled manner via interceptors.

## License

BSD-3-Clause
