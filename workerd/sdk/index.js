/**
 * @weir/sdk — Lightweight helpers for authoring Weir Dynamic Worker interceptors.
 *
 * Interceptors export any combination of:
 *   - onAuth(req, ctx, env)           -> ctx.allow(...) | ctx.deny(status, reason) | ctx.abstain()
 *   - onPreInference(req, ctx, env)   -> ctx.pass() | ctx.mutate({ input_text | raw_body }) | ctx.reject(status, code, msg)
 *   - onPostStream(events, ctx, env)  -> { mutated, aborted, events }
 */

/**
 * Zero-overhead identity helper for typing a Weir interceptor module export.
 */
export function defineInterceptor(interceptor) {
  return interceptor;
}

/**
 * Runs a cross-chunk streaming transform with a sliding `holdbackBytes` lookahead window
 * so redaction patterns (SSNs, API keys, secrets) spanning token boundaries are caught cleanly.
 */
export function transformTextStream(events, transformFn, holdbackBytes = 64) {
  let holdback = "";
  let mutated = false;
  const out = [];

  for (const ev of events) {
    if (ev.event_type !== "text_delta") {
      if (holdback.length > 0 && (ev.event_type === "done" || ev.event_type === "usage")) {
        const finalChunk = transformFn(holdback);
        if (finalChunk !== holdback) mutated = true;
        out.push({
          event_type: "text_delta",
          delta: finalChunk,
          raw_sse: "",
          input_tokens: 0,
          output_tokens: 0,
        });
        holdback = "";
      }
      out.push(ev);
      continue;
    }

    const combined = holdback + (ev.delta || "");
    const safeLen = Math.max(0, combined.length - holdbackBytes);
    if (safeLen > 0) {
      const safeSlice = combined.slice(0, safeLen);
      const rewritten = transformFn(safeSlice);
      if (rewritten !== safeSlice) mutated = true;
      out.push({
        event_type: "text_delta",
        delta: rewritten,
        raw_sse: rewritten === ev.delta && holdback.length === 0 ? ev.raw_sse : "",
        input_tokens: 0,
        output_tokens: 0,
      });
    }
    holdback = combined.slice(safeLen);
  }

  if (holdback.length > 0) {
    const tail = transformFn(holdback);
    if (tail !== holdback) mutated = true;
    out.push({
      event_type: "text_delta",
      delta: tail,
      raw_sse: "",
      input_tokens: 0,
      output_tokens: 0,
    });
  }

  return { mutated, aborted: false, events: out };
}

/**
 * Instantiates a pre-compiled `WebAssembly.Module` fresh for a single invocation,
 * runs `__wasm_call_ctors()` if exported, awaits `fn(instance)`, and drops references
 * in `finally`. Use this in hybrid JS + Wasm interceptors (`manifest.wasm`) instead of
 * hoisting `new WebAssembly.Instance(...)` to module top-level, which would share linear
 * memory and shadow stacks across concurrent requests on cached isolates.
 */
export async function withWasmInstance(wasmModule, imports, fn) {
  let instance = new WebAssembly.Instance(wasmModule, imports || {});
  try {
    if (typeof instance.exports.__wasm_call_ctors === "function") {
      instance.exports.__wasm_call_ctors();
    }
    return await fn(instance);
  } finally {
    instance = null;
  }
}
