# AGENTS.md

Concise working guide for coding agents modifying **Weir** (`github.com/elithrar/weir`, BSD-3-Clause).

## Architecture & Layout

- `src/` — Blood (`blood` v0.0.30+) gateway core: ingress, TLS/AWS-LC, JSONC parsing/validation (`jsonc.blood`, `config.blood`), load-time Wasm binary/Memory-section validator (`wasm.blood`), 3-tier auth & cryptographic JWT verification (`auth.blood`), rule matching (`rules.blood`), zero-loss / IR protocol translation (`ir.blood`, `proxy.blood`), OTel/Prometheus histograms (`telemetry.blood`), and `workerd` IPC/supervision (`workerd.blood`, `main.blood`).
- `sdk/blood/` — Zero-`Unsafe` sibling Blood Wasm SDK (`weir_sdk`) mirroring `@weir/sdk` for compiling pure `.wasm` interceptors (`entry: "hook.wasm"`) via pull-input/push-result + caller-allocated JSPI host imports.
- `workerd/` — Local `workerd` Dispatcher (`dispatcher.js`) and `@weir/sdk` (`sdk/index.js`, `sdk/index.d.ts`, `sdk/package.json`; types also published at `https://weir.questionable.services/types/weir-sdk.d.ts`). Uses `WorkerLoader` (`env.LOADER.get` / `env.LOADER.load`) to run hot-reloadable JS/TS and pure/hybrid Wasm interceptors in isolated V8 isolates.
- `examples/*` — Self-contained examples; each directory must stay isolated with its own `weir.jsonc`, `interceptors/`, and `README.md`.
- `schemas/` — JSON Schema (Draft 2020-12) definitions for `weir.jsonc` (`schemas/weir.schema.json`) and interceptor manifests (`schemas/manifest.schema.json`), also published at `https://weir.questionable.services/schemas/`.
- `docs/` — Single-page static Astro site styled with vendored `elithrar/oscilloscope` (`docs/vendor/oscilloscope/`), deployed to Cloudflare Workers Static Assets (`weir-docs` → `weir.questionable.services`).
- `scripts/e2e_test.mjs` & `scripts/wasm_e2e_test.mjs` — End-to-end tests booting compiled `bin/weir serve` + supervised `workerd` against local mock OpenAI, Anthropic, policy, and OLAP servers (including compiled Blood → Wasm hooks and adversarial memory-bridge/egress tests).

## Build, Check & Test

```sh
blood check
blood test --guard
blood build --dev -o bin/weir
for cfg in examples/*/weir.jsonc; do ./bin/weir check --config "$cfg"; done
node scripts/e2e_test.mjs
node scripts/wasm_e2e_test.mjs
```

Blood gotchas:
- `region` is a reserved keyword; escape as `r#region`.
- `provide` AWS-LC crypto/TLS layers directly in `main()` or `test` blocks, not helper functions.
- Loopback IPC to `workerd` requires `http.Client.Reactor(http.ClientReactorConfig { allow_http: true, allow_private_ips: true })`; `http.Client.Live` rejects plaintext `http://`.
- `metrics` instruments and `std.sys.IoChild` are linear; consume on all paths via `defer`/`errdefer`.

## Configuration (`weir.jsonc`)

- Format is **JSONC only** (no YAML/TOML). Schemas live in `schemas/weir.schema.json` and `schemas/manifest.schema.json`; always validate with `weir check --config <path>`.
- **Static boot config** (restart required): `server.*` (except `inline_budget_ms` and `media_ipc_max_field_bytes`, which hot-reload), `workerd.*`, `telemetry.*`.
- **Hot-reloadable config** (atomic swap, validated with the same checks as `weir check`): `upstreams`, `model_routes`, `auth`, `rules`, `interceptor_grants`, `interceptors/`, and `file:*` secret rotations. Invalid reloads must keep the last-known-good snapshot and keys active.
- **Security invariants**:
  - `x-weir-api-key` is always stripped before upstream dispatch; never forward caller `Authorization` on `managed` routes, never forward a verified Weir JWT onto a `passthrough` upstream, and keep `passthrough` headers strictly protocol-bound.
  - `jwt_issuers[].fail_closed` (default `true`) rejects invalid/expired JWTs and unauthenticated callers with HTTP `401`. `managed` and `exchange` upstreams fail closed (`401`) unless authenticated (or `allow_anonymous: true` for `managed`); `exchange` never falls through to `managed`.
  - `key_fingerprints` require `>= 32` hex chars (128+ bits) matched in constant time (supports `WEIR_FINGERPRINT_KEY` HMAC-SHA256 or SHA-256). `stamp_upstream_user_hash` uses keyed `HMAC-SHA256(WEIR_AUDIT_SALT, ...)` and is stripped from untrusted IPC payloads.
  - Untrusted `manifest.jsonc` files may only reference `secret:<name>` (never `env:`/`file:`), and every `secret:*` and `crypto.keys` binding must be explicitly granted by ops in `weir.jsonc` `interceptor_grants`.
  - Ignore `X-Gateway-*` headers unless `server.trusted_proxy_headers: true`.
  - Keep `workerd.isolate_memory_mb <= 3584`, `server.max_body_mb` in `1..512`, `manifest.name == dir_name`, `manifest.entry` strictly relative without symlinks or `..`, `upstreams.*.base_url` HTTPS-only unless `allow_insecure_http: true`, non-empty `http.allowed_hosts` when `http.enabled: true`, and valid `auth.jwt_issuers` (`HS256|HS384|HS512|EdDSA` + `key_ref`).
  - Secrets are never stored inline in `weir.jsonc`; resolve via `env:*`, `file:*`, `WEIR_SECRET_*`, or `WEIR_KEY_*` (>= 32 bytes).
  - `/metrics` is loopback-only by default (use `telemetry.metrics_bearer_token_ref` or `metrics_public: true` on `0.0.0.0`) and normalizes `model` labels to configured `model_routes` patterns (`other` fallback).
- **Multimodal & media-safe IPC**:
  - Raw binary/multipart uploads (`/v1/files`, `/v1/images/*`, `/v1/audio/*`, `/v1/videos*`, `/upload/v1beta/*`) and native Gemini `/v1beta/*` (with `x-goog-api-key` and query params like `?alt=sse`; `?key=` is stripped on `managed`/`exchange` routes) pass through bit-for-bit without UTF-8/JSON coercion.
  - Embedded base64/data-URI media blobs in JSON requests/responses are stripped to `[weir:media_omitted ...]` placeholders before loopback IPC to `workerd` (controlled by `server.media_ipc_max_field_bytes`, default 4096) while Blood preserves the original bytes intact for upstream dispatch.

## Interceptors & Capabilities

- Each interceptor lives in `interceptors/<name>/` with an entry module (`index.js` / TS or compiled `hook.wasm`) and `manifest.jsonc` (`manifest.name` must match the directory name; symlinks are rejected).
- **Wasm interceptors**: Pure mode (`entry: "hook.wasm"`) auto-generates a JSPI wrapper inside the Dynamic Worker with a fresh per-invocation `WebAssembly.Instance`, pull-input/push-result + caller-allocated host imports (`sdk/blood`), and streaming `-ENOBUFS` response caps. Hybrid mode (`entry: "index.js"` + `wasm: "helper.wasm"`) mounts the `.wasm` alongside user JS (use `withWasmInstance` from `@weir/sdk`). Both modes validate Wasm binaries and Memory sections at load time (`src/wasm.blood`) and on `POST /bundles` (`workerd/dispatcher.js`); `/dispatch/*` sends `wasm_sha256` only.
- **Inline vs. Tap**:
  - `inline` (`auth`, `pre`, `post`): synchronous, budgeted (`timeout_ms`, `server.inline_budget_ms`), `fail_closed` or `fail_open`. Streaming `post` uses a sliding holdback window (`stream.holdback_bytes`, e.g. 64B) to catch patterns split across SSE chunks.
  - `tap` (`auth`, `pre`, `post`): read-only, detached via `ctx.waitUntil()`, 0 ms TTFT impact.
- **Auth hooks** are strictly tri-state: `ctx.allow(...)`, `ctx.deny(status, msg)` (hard reject, never falls back), or `ctx.abstain()`. `allow`/`deny` require `capabilities.mutate: true`; raw `admission_token` / `authorization_header` require explicit `capabilities.auth.read_admission_token` / `read_upstream_authorization`; `upstream_auth_header` is allowlisted to `authorization`, `x-api-key`, `x-goog-api-key`.
- **Default-deny capabilities** (enforced at the host boundary in `workerd/dispatcher.js`):
  - `telemetry`: scoped `TelemetryBinding` stub with automatic token/secret redaction (`logs`, `otel`, `max_custom_metrics`).
  - `auth`: `read_admission_token` / `read_upstream_authorization` (both default `false`).
  - `mutate`: mutations, auth allow/deny decisions, and aborts are dropped unless `mutate: true`.
  - `http`: `globalOutbound: null` when off. When on, all `fetch()` routes through `EgressProxy` with HTTPS-by-default (`allow_http: true` required for plaintext HTTP; credentials are never injected over `http://`), strict `(host, effectivePort)` matching, `allowed_methods`, `allow_inline`, per-invocation `max_requests`, `redirect: "manual"`, stripped `cookie`/`proxy-authorization`/`authorization`, and host-injected `secret:*` credentials.
  - `crypto`: `__lockdown.js` is imported first to mask `globalThis.crypto` before top-level ESM evaluation when `webcrypto_keyless: false`; host-side `CryptoBinding` (`env.CRYPTO`) enforces >= 32-byte keys, caches `CryptoKey`s, domain-separates `hmacSha256` vs 128-bit `tokenize`, and exposes constant-time `verifyHmac`.
- Always preserve Blood-side OTel latency wrapping (`weir_interceptor_inline_ttft_overhead_ms`, `weir_interceptor_chunk_overhead_ms`, `weir_interceptor_duration_ms`, `weir_interceptor_ipc_overhead_ms`) and `auth_source` token attribution.

## Deployment

### Weir Binary + `workerd`
- `weir serve --config ./weir.jsonc` stages PID-scoped `.weir.<pid>.workerd.capnp.tmp` and `.weir.<pid>.dispatcher.js.tmp` (unlinked on exit), generates an ephemeral 256-bit `WEIR_IPC_TOKEN` passed via a minimal secret-free env, and supervises `workerd serve --experimental` (add `--debug-workerd` for `--verbose`).
- For sidecar/container deployments, set `WEIR_IPC_TOKEN` (>= 32 chars) on both `workerd` and `weir serve --workerd-external`.
- Keep `workerd.deny_cidrs` blocking cloud metadata/link-local ranges (`169.254.0.0/16`, `fe80::/10`).

### Docs Site (`docs/` → `weir.questionable.services`)
- Static Astro app (`cd docs && npm run build` → `docs/dist/`), configured in `docs/cloudflare.config.ts` (`weir-docs`, `compatibilityDate: "2027-01-01"`, custom domain `weir.questionable.services`, Workers Observability + traces enabled).
- Keep the docs single-page, concise, and faithful to `elithrar/oscilloscope` tokens (minimal paper-bevel flow diagram, bullet lists over dense prose/cards, light/dark support).
- Deploy via `cf deploy` (or the Cloudflare Workers Static Assets API). If uploading assets via API `FormData`, **always attach each file as a `Blob` with an explicit MIME `type` and filename** (`text/html`, `text/css`, `image/svg+xml`, `image/png`, `font/woff2`)—uploading bare strings omits `Content-Type` and triggers browser download prompts under `x-content-type-options: nosniff`.
- After every docs deploy, verify `HTTP/2 200` and `content-type` headers on `/`, the active `/_astro/index.*.css`, `/weir-logo.svg`, and `/og.png`.
