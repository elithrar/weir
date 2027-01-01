# 03 — Async Taps: Cloudflare Clef Classification & OLAP Export

Runs two read-only `tap` interceptors via `workerd` `ctx.waitUntil()` with zero impact on inference TTFT:
- **`clef-classifier`**: Calls Cloudflare's `clef-flash` decision model (`POST` only to `api.cloudflare.com`, token injected by `EgressProxy`).
- **`olap-exporter`**: Streams structured usage & billing rows (`auth_source`, `input_tokens`, `output_tokens`) to ClickHouse.

Both declare `http.allow_inline: false`—`weir check` refuses to load them if anyone mistakenly wires them into an `inline` rule.

```sh
weir check --config examples/03-async-tap-clef-olap/weir.jsonc
weir serve --config examples/03-async-tap-clef-olap/weir.jsonc
```
