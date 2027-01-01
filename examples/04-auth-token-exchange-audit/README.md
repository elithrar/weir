# 04 — Auth Interceptor: Tri-State Token Exchange & Pseudonymous Audit Logging

Demonstrates Weir's database-free auth capabilities:
- **Dual-header split:** `x-weir-api-key` admits the caller and is always stripped before reaching upstream.
- **Tri-state return:** `ctx.allow(...)`, `ctx.deny(401, ...)` (never falls back), or `ctx.abstain()` (falls through to baseline fingerprint/verified JWT/default).
- **Split `crypto` capability:** Secret HMAC keys (`audit-hmac-v1`) remain host-side behind `env.CRYPTO`; the Dynamic Worker never sees raw key material.

```sh
export WEIR_KEY_AUDIT_HMAC_V1="replace-with-32-byte-secret"
export WEIR_JWT_KEY="replace-with-jwt-verifying-secret"
weir check --config examples/04-auth-token-exchange-audit/weir.jsonc
weir serve --config examples/04-auth-token-exchange-audit/weir.jsonc
```
