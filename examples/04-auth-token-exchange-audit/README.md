# 04 — Auth Interceptor: Tri-State Token Exchange & Pseudonymous Audit Logging

Demonstrates Weir's LiteLLM-inspired auth capabilities without a database:
- **Dual-header split:** `x-weir-api-key` admits the caller and is always stripped before reaching upstream.
- **Tri-state return:** `ctx.allow(...)`, `ctx.deny(401, ...)` (never falls back), or `ctx.abstain()` (falls through to baseline fingerprint/OIDC/default).
- **Split `crypto` capability:** Secret HMAC keys (`audit-hmac-v1`) remain host-side behind `env.CRYPTO`; the Dynamic Worker never sees raw key material.

```sh
weir check --config examples/04-auth-token-exchange-audit/weir.jsonc
weir serve --config examples/04-auth-token-exchange-audit/weir.jsonc
```
