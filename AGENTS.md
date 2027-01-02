# AGENTS.md

Concise working guide for coding agents modifying **Weir** (`github.com/elithrar/weir`, BSD-3-Clause).

## Architecture & Layout

- `src/` — Blood (`blood` v0.0.30+) gateway core: ingress, TLS/AWS-LC, JSONC parsing/validation (`jsonc.blood`, `config.blood`), 3-tier auth & cryptographic JWT verification (`auth.blood`), rule matching (`rules.blood`), zero-loss / IR protocol translation (`ir.blood`, `proxy.blood`), OTel/Prometheus histograms (`telemetry.blood`), and `workerd` IPC/supervision (`workerd.blood`, `main.blood`).
- `workerd/` — Local `workerd` Dispatcher (`dispatcher.js`) and SDK (`sdk/index.js`). Uses `WorkerLoader` (`env.LOADER.get(cacheKey, ...)`) to run hot-reloadable JS/TS interceptors in isolated V8 isolates.
- `examples/*` — Self-contained examples; each directory must stay isolated with its own `weir.jsonc`, `interceptors/`, and `README.md`.
- `schemas/` — JSON Schema (Draft 2020-12) definitions for `weir.jsonc` (`schemas/weir.schema.json`) and interceptor manifests (`schemas/manifest.schema.json`), also published at `https://weir.questionable.services/schemas/`.
- `docs/` — Single-page static Astro site styled with vendored `elithrar/oscilloscope` (`docs/vendor/oscilloscope/`), deployed to Cloudflare Workers Static Assets (`weir-docs` → `weir.questionable.services`).
- `scripts/e2e_test.mjs` — End-to-end test booting compiled `bin/weir serve` + supervised `workerd` against local mock OpenAI, Anthropic, and OLAP servers.

## Build, Check & Test

```sh
blood check
blood test
blood build --dev -o bin/weir
for cfg in examples/*/weir.jsonc; do ./bin/weir check --config "$cfg"; done
node scripts/e2e_test.mjs
```

Blood gotchas:
- `region` is a reserved keyword; escape as `r#region`.
- `provide` AWS-LC crypto/TLS layers directly in `main()` or `test` blocks, not helper functions.
- Loopback IPC to `workerd` requires `http.Client.Reactor(http.ClientReactorConfig { allow_http: true, allow_private_ips: true })`; `http.Client.Live` rejects plaintext `http://`.
- `metrics` instruments and `std.sys.IoChild` are linear; consume on all paths via `defer`/`errdefer`.

## Configuration (`weir.jsonc`)

- Format is **JSONC only** (no YAML/TOML). Schemas live in `schemas/weir.schema.json` and `schemas/manifest.schema.json`; always validate with `weir check --config <path>`.
- **Static boot config** (restart required): `server.*`, `workerd.*`, `telemetry.*`.
- **Hot-reloadable config** (atomic swap, validated with the same checks as `weir check`): `upstreams`, `model_routes`, `auth`, `rules`, and `interceptors/`. Invalid reloads must keep the last-known-good snapshot active.
- **Security invariants**:
  - `x-weir-api-key` is always stripped before upstream dispatch; never forward caller `Authorization` on `managed` routes.
  - Ignore `X-Gateway-*` headers unless `server.trusted_proxy_headers: true`.
  - Keep `workerd.isolate_memory_mb <= 3584`, `server.max_body_mb` in `1..512`, `manifest.entry` strictly relative without `..`, non-empty `http.allowed_hosts` when `http.enabled: true`, and valid `auth.jwt_issuers` (`HS256|HS384|HS512|EdDSA` + `key_ref`).
  - Secrets are never stored inline in `weir.jsonc`; resolve via `env:*`, `file:*`, `WEIR_SECRET_*`, or `WEIR_KEY_*`.
- **Multimodal & media-safe IPC**:
  - Raw binary/multipart uploads (`/v1/files`, `/v1/images/*`, `/v1/audio/*`, `/v1/videos*`, `/upload/v1beta/*`) and native Gemini `/v1beta/*` (with `x-goog-api-key` and query params like `?alt=sse`) pass through bit-for-bit without UTF-8/JSON coercion.
  - Embedded base64/data-URI media blobs in JSON requests/responses are stripped to `[weir:media_omitted ...]` placeholders before loopback IPC to `workerd` (controlled by `server.media_ipc_max_field_bytes`, default 4096) while Blood preserves the original bytes intact for upstream dispatch.

## Interceptors & Capabilities

- Each interceptor lives in `interceptors/<name>/` with an entry module (`index.js` / TS) and `manifest.jsonc`.
- **Inline vs. Tap**:
  - `inline` (`auth`, `pre`, `post`): synchronous, budgeted (`timeout_ms`, `server.inline_budget_ms`), `fail_closed` or `fail_open`. Streaming `post` uses a sliding holdback window (`stream.holdback_bytes`, e.g. 64B) to catch patterns split across SSE chunks.
  - `tap` (`pre`, `post`): read-only, detached via `ctx.waitUntil()`, 0 ms TTFT impact.
- **Auth hooks** are strictly tri-state: `ctx.allow(...)`, `ctx.deny(status, msg)` (hard reject, never falls back), or `ctx.abstain()` (fall through to key fingerprints / verified JWT / pass-through).
- **Default-deny capabilities** (enforced at the host boundary in `workerd/dispatcher.js`):
  - `telemetry`: scoped `TelemetryBinding` stub only (`logs`, `otel`, `max_custom_metrics`).
  - `mutate`: mutations/aborts are dropped unless `mutate: true`.
  - `http`: `globalOutbound: null` when off. When on, all `fetch()` routes through `EgressProxy` with `allowed_hosts`, `allowed_methods`, `allow_inline`, `max_requests`, `redirect: "manual"` (prevents 3xx SSRF bypasses), and host-injected credentials (`secret:*`). Scripts with `allow_inline: false` cannot be wired into inline stages.
  - `crypto`: split between `webcrypto_keyless` (in-isolate) and host-side `CryptoBinding` (`env.CRYPTO`, keyed HMAC/tokenization). Never pass raw `host_secrets` or `host_keys` into Dynamic Worker payloads.
- Always preserve Blood-side OTel latency wrapping (`weir_interceptor_inline_ttft_overhead_ms`, `weir_interceptor_chunk_overhead_ms`, `weir_interceptor_duration_ms`, `weir_interceptor_ipc_overhead_ms`) and `auth_source` token attribution.

## Deployment

### Weir Binary + `workerd`
- `weir serve --config ./weir.jsonc` stages PID-scoped `.weir.<pid>.workerd.capnp.tmp` and `.weir.<pid>.dispatcher.js.tmp` and supervises `workerd serve --experimental` automatically.
- For sidecar/container deployments, run `workerd serve --experimental` separately and pass `--workerd-external` to `weir serve`.
- Keep `workerd.deny_cidrs` blocking cloud metadata/link-local ranges (`169.254.0.0/16`, `fe80::/10`).

### Docs Site (`docs/` → `weir.questionable.services`)
- Static Astro app (`cd docs && npm run build` → `docs/dist/`), configured in `docs/cloudflare.config.ts` (`weir-docs`, `compatibilityDate: "2027-01-01"`, custom domain `weir.questionable.services`, Workers Observability + traces enabled).
- Keep the docs single-page, concise, and faithful to `elithrar/oscilloscope` tokens (minimal paper-bevel flow diagram, bullet lists over dense prose/cards, light/dark support).
- Deploy via `cf deploy` (or the Cloudflare Workers Static Assets API). If uploading assets via API `FormData`, **always attach each file as a `Blob` with an explicit MIME `type` and filename** (`text/html`, `text/css`, `image/svg+xml`, `image/png`, `font/woff2`)—uploading bare strings omits `Content-Type` and triggers browser download prompts under `x-content-type-options: nosniff`.
- After every docs deploy, verify `HTTP/2 200` and `content-type` headers on `/`, the active `/_astro/index.*.css`, `/weir-logo.svg`, and `/og.png`.
