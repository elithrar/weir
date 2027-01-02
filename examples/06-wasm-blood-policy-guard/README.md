# Example 06: Blood → WebAssembly Policy Guard (`entry: "hook.wasm"`)

A pure WebAssembly pre-inference interceptor compiled from Blood (`sdk/blood`) with zero JavaScript glue code. It exercises all three host bindings inside a fresh per-invocation `WebAssembly.Instance` via JSPI:

- `ctx.crypto.tokenize` — derives a domain-separated actor token without key material entering Wasm or V8.
- `ctx.http.post` — calls an external policy service through `EgressProxy` with host-injected `secret:policy_token`.
- `ctx.telemetry.log` & `ctx.telemetry.metric` — emits redacted structured logs and bounded OTel metrics.

## Build the Wasm hook

Requires `lld` (`wasm-ld` on `PATH`):

```sh
blood build policy_guard --target wasm32-unknown-unknown --emit cdylib --wasm-stack-size 131072 \
  -o examples/06-wasm-blood-policy-guard/interceptors/policy-guard/hook.wasm
```

## Validate & Run

```sh
./bin/weir check --config examples/06-wasm-blood-policy-guard/weir.jsonc

WEIR_KEY_AUDIT_HMAC_V1="0123456789abcdef0123456789abcdef" \
WEIR_SECRET_POLICY_TOKEN="policy-service-bearer-token" \
./bin/weir serve --config examples/06-wasm-blood-policy-guard/weir.jsonc
```
