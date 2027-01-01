import { WorkerEntrypoint } from "cloudflare:workers";

/**
 * Capability-enforced outbound HTTP proxy attached via `globalOutbound` to Dynamic Workers
 * whose JSONC manifest grants `capabilities.http.enabled = true`.
 */
export class EgressProxy extends WorkerEntrypoint {
  #requestCount = 0;

  async fetch(request) {
    const { interceptorId, policy, mode, secrets } = this.ctx.props;
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    const hostname = url.hostname.toLowerCase();
    const hostPort = url.port ? `${hostname}:${url.port}` : hostname;

    if (url.protocol !== "http:" && url.protocol !== "https:") {
      console.warn(JSON.stringify({
        event: "weir.egress.denied",
        interceptor: interceptorId,
        host: hostPort,
        method,
        reason: "protocol_not_allowed",
      }));
      return new Response(
        JSON.stringify({ error: "egress_denied", reason: `protocol ${url.protocol} is not allowed` }),
        { status: 403, headers: { "content-type": "application/json" } },
      );
    }

    if (mode === "inline" && !policy.allow_inline) {
      console.warn(JSON.stringify({
        event: "weir.egress.denied",
        interceptor: interceptorId,
        host: hostPort,
        method,
        reason: "allow_inline_false",
      }));
      return new Response(
        JSON.stringify({ error: "egress_denied", reason: "http.allow_inline is false" }),
        { status: 403, headers: { "content-type": "application/json" } },
      );
    }

    const allowedMethods = (policy.allowed_methods || []).map((m) => m.toUpperCase());
    if (allowedMethods.length > 0 && !allowedMethods.includes(method)) {
      console.warn(JSON.stringify({
        event: "weir.egress.denied",
        interceptor: interceptorId,
        host: hostPort,
        method,
        reason: "method_not_allowed",
      }));
      return new Response(
        JSON.stringify({ error: "egress_denied", reason: `method ${method} not in allowed_methods` }),
        { status: 403, headers: { "content-type": "application/json" } },
      );
    }

    const allowedHosts = (policy.allowed_hosts || []).map((h) => String(h).toLowerCase());
    const hostOk = allowedHosts.includes(hostPort) || allowedHosts.includes(hostname);
    if (!hostOk) {
      console.warn(JSON.stringify({
        event: "weir.egress.denied",
        interceptor: interceptorId,
        host: hostPort,
        method,
        reason: "host_not_allowed",
      }));
      return new Response(
        JSON.stringify({ error: "egress_denied", reason: `host ${hostPort} not in allowed_hosts` }),
        { status: 403, headers: { "content-type": "application/json" } },
      );
    }

    const maxReqs = policy.max_requests || 2;
    this.#requestCount += 1;
    if (this.#requestCount > maxReqs) {
      return new Response(
        JSON.stringify({ error: "egress_denied", reason: `max_requests (${maxReqs}) exceeded` }),
        { status: 429, headers: { "content-type": "application/json" } },
      );
    }

    const headers = new Headers(request.headers);
    const credsMap = policy.credentials || {};
    const credRef = credsMap[hostPort] || credsMap[hostname] || credsMap[url.hostname];
    if (credRef && secrets && secrets[credRef]) {
      headers.set("authorization", `Bearer ${secrets[credRef]}`);
    }

    const timeoutMs = policy.timeout_ms || 1000;
    const t0 = performance.now();
    try {
      // redirect: "manual" prevents SSRF bypasses where an allowed host 302-redirects to an internal IP.
      const resp = await fetch(new Request(request, { headers }), {
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (resp.status >= 300 && resp.status < 400) {
        console.warn(JSON.stringify({
          event: "weir.egress.denied",
          interceptor: interceptorId,
          host: hostPort,
          method,
          reason: "redirect_blocked",
        }));
        return new Response(
          JSON.stringify({ error: "egress_denied", reason: "HTTP redirects are disabled by egress policy" }),
          { status: 403, headers: { "content-type": "application/json" } },
        );
      }
      console.log(JSON.stringify({
        event: "weir.egress.ok",
        interceptor: interceptorId,
        host: hostPort,
        method,
        status: resp.status,
        duration_ms: Number((performance.now() - t0).toFixed(3)),
      }));
      return resp;
    } catch (err) {
      console.error(JSON.stringify({
        event: "weir.egress.error",
        interceptor: interceptorId,
        host: hostPort,
        method,
        error: String(err),
        duration_ms: Number((performance.now() - t0).toFixed(3)),
      }));
      return new Response(JSON.stringify({ error: "egress_failed", detail: String(err) }), {
        status: 502,
        headers: { "content-type": "application/json" },
      });
    }
  }
}

/**
 * Capability-scoped telemetry binding (`env.TELEMETRY`) so network-blind interceptors
 * can still emit structured logs and bounded custom OTel attributes/metrics.
 */
export class TelemetryBinding extends WorkerEntrypoint {
  #metricCount = 0;

  async log(level, message, fields = {}) {
    const { interceptorId, version, policy } = this.ctx.props;
    if (policy && policy.logs === false) return;
    console.log(JSON.stringify({
      event: "weir.interceptor.log",
      level: String(level || "info"),
      interceptor: interceptorId,
      version,
      message: String(message),
      fields,
    }));
  }

  async metric(name, value, labels = {}) {
    const { interceptorId, version, policy } = this.ctx.props;
    if (!policy || !policy.otel) return;
    const cap = policy.max_custom_metrics ?? 4;
    if (this.#metricCount >= cap) return;
    this.#metricCount += 1;
    console.log(JSON.stringify({
      event: "weir.interceptor.custom_metric",
      name: `weir.interceptor.custom.${String(name)}`,
      value: Number(value),
      labels,
      interceptor: interceptorId,
      version,
    }));
  }

  async setAttr(key, value) {
    const { interceptorId, version, policy } = this.ctx.props;
    if (!policy || !policy.otel) return;
    console.log(JSON.stringify({
      event: "weir.interceptor.span_attr",
      interceptor: interceptorId,
      version,
      key: String(key),
      value,
    }));
  }
}

/**
 * Host-managed keyed crypto binding (`env.CRYPTO`) so secret key material never enters
 * a Dynamic Worker isolate.
 */
export class CryptoBinding extends WorkerEntrypoint {
  async hmacSha256(keyRef, input) {
    const { interceptorId, policy, hostKeys } = this.ctx.props;
    const allowedKeys = policy?.keys || [];
    if (!allowedKeys.includes(keyRef)) {
      throw new Error(`crypto capability denied: key '${keyRef}' not declared for ${interceptorId}`);
    }
    const secretMaterial = hostKeys?.[keyRef];
    if (!secretMaterial) {
      throw new Error(`crypto key '${keyRef}' is not provisioned on host (set WEIR_KEY_${keyRef.toUpperCase().replace(/[^A-Z0-9]/g, "_")})`);
    }
    const rawKey = new TextEncoder().encode(secretMaterial);
    const cryptoKey = await crypto.subtle.importKey(
      "raw",
      rawKey,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const sig = await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(String(input)));
    return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  async tokenize(keyRef, value) {
    const mac = await this.hmacSha256(keyRef, value);
    return `tok_${mac.slice(0, 16)}`;
  }
}

/**
 * Tail Worker capturing console output and uncaught exceptions from Dynamic Workers.
 */
export class InterceptorTail extends WorkerEntrypoint {
  async tail(events) {
    const { interceptorId, version } = this.ctx.props;
    for (const ev of events || []) {
      for (const exc of ev.exceptions || []) {
        console.error(JSON.stringify({
          event: "weir.interceptor.exception",
          interceptor: interceptorId,
          version,
          name: exc.name,
          message: exc.message,
        }));
      }
    }
  }
}

/**
 * Generates the Dynamic Worker bootstrap module that:
 * 1. Masks `globalThis.crypto` unless `capabilities.crypto.webcrypto_keyless` is granted.
 * 2. Wraps user hooks into a uniform Workers RPC `WorkerEntrypoint`.
 */
function buildBootstrapShim(manifest) {
  const allowKeylessCrypto = Boolean(
    manifest?.capabilities?.crypto?.enabled && manifest?.capabilities?.crypto?.webcrypto_keyless,
  );
  return `
import { WorkerEntrypoint } from "cloudflare:workers";
import userMod from "./interceptor.js";

const ALLOW_KEYLESS_CRYPTO = ${allowKeylessCrypto ? "true" : "false"};
if (!ALLOW_KEYLESS_CRYPTO) {
  try {
    Object.defineProperty(globalThis, "crypto", {
      value: undefined,
      writable: false,
      configurable: false,
    });
  } catch (_) {}
}

function makeCtx(meta, env) {
  return {
    ...meta,
    pass: () => ({ action: "pass" }),
    mutate: (patch) => ({ action: "mutate", ...patch }),
    reject: (status, code, message) => ({ action: "reject", status, code, message }),
    abort: (status, code, message) => ({ action: "abort", status, code, message }),
    allow: (patch = {}) => ({ decision: "allow", ...patch }),
    abstain: () => ({ decision: "abstain" }),
    deny: (status = 403, reason = "forbidden") => ({ decision: "reject", status, reason }),
    telemetry: env.TELEMETRY,
    crypto: env.CRYPTO,
  };
}

export class WeirHookEntrypoint extends WorkerEntrypoint {
  async runAuth(payload) {
    const fn = typeof userMod?.onAuth === "function" ? userMod.onAuth : null;
    if (!fn) return { decision: "abstain" };
    return await fn(payload, makeCtx({ stage: "auth" }, this.env), this.env);
  }

  async runPre(payload) {
    const fn = typeof userMod?.onPreInference === "function" ? userMod.onPreInference : null;
    if (!fn) return { action: "pass" };
    return await fn(payload.request, makeCtx({ stage: "pre", principal: payload.principal }, this.env), this.env);
  }

  async runPost(payload) {
    const fn = typeof userMod?.onPostStream === "function" ? userMod.onPostStream : null;
    if (!fn) return { mutated: false, aborted: false, events: payload.events };
    const ctx = makeCtx({
      stage: "post",
      principal: payload.principal,
      upstream: payload.upstream,
      model: payload.model,
      holdbackBytes: payload.holdback_bytes || 0,
    }, this.env);
    return await fn(payload.events, ctx, this.env);
  }
}

export default {
  fetch() {
    return new Response("Weir Dynamic Worker uses Workers RPC", { status: 404 });
  },
};
`;
}

function loadDynamicWorker(env, ctx, step) {
  const cacheKey = `${step.name}:${step.code_sha256}:${step.manifest_sha256}:${step.mode}:${step.secrets_sha256 || ""}`;
  return env.LOADER.get(cacheKey, async () => {
    const caps = step.manifest?.capabilities || {};
    const httpCap = caps.http || { enabled: false };
    const globalOutbound = httpCap.enabled
      ? ctx.exports.EgressProxy({
          props: {
            interceptorId: step.name,
            policy: httpCap,
            mode: step.mode,
            secrets: step.host_secrets || {},
          },
        })
      : null;

    const envBindings = {
      TELEMETRY: ctx.exports.TelemetryBinding({
        props: {
          interceptorId: step.name,
          version: (step.code_sha256 || "").slice(0, 12),
          policy: caps.telemetry || { logs: true, otel: false },
        },
      }),
    };

    if (caps.crypto?.enabled) {
      envBindings.CRYPTO = ctx.exports.CryptoBinding({
        props: {
          interceptorId: step.name,
          policy: caps.crypto,
          hostKeys: step.host_keys || {},
        },
      });
    }

    return {
      compatibilityDate: "2026-12-29",
      mainModule: "__bootstrap.js",
      modules: {
        "__bootstrap.js": buildBootstrapShim(step.manifest),
        "interceptor.js": step.code,
      },
      env: envBindings,
      globalOutbound,
      tails: [
        ctx.exports.InterceptorTail({
          props: {
            interceptorId: step.name,
            version: (step.code_sha256 || "").slice(0, 12),
          },
        }),
      ],
    };
  });
}

async function withTimeout(promise, timeoutMs) {
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timeout after ${timeoutMs}ms`)), timeoutMs);
  });
  try {
    return await Promise.race([promise, timeoutPromise]);
  } finally {
    clearTimeout(timer);
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === "/healthz") {
      return Response.json({ status: "ok", runtime: "workerd-dispatcher" });
    }

    if (request.method !== "POST") {
      return new Response("Method Not Allowed", { status: 405 });
    }

    const body = await request.json();

    if (url.pathname === "/dispatch/auth") {
      return handleAuth(body, env, ctx);
    }
    if (url.pathname === "/dispatch/pre") {
      return handlePre(body, env, ctx);
    }
    if (url.pathname === "/dispatch/post-stream") {
      return handlePostStream(body, env, ctx);
    }

    return new Response("Not Found", { status: 404 });
  },
};

async function handleAuth(body, env, ctx) {
  const timings = [];
  let finalDecision = {
    decision: "abstain",
    status: 403,
    reason: "",
    user: "",
    groups: [],
    upstream_auth_header: "",
    upstream_auth_value: "",
  };

  const safeAuthPayload = {
    route: body.route,
    upstream: body.upstream,
    key_fingerprint: body.key_fingerprint,
    authorization_header: body.authorization_header,
    admission_token: body.admission_token,
    baseline: body.baseline,
  };

  for (const step of body.steps || []) {
    const t0 = performance.now();
    try {
      const stub = loadDynamicWorker(env, ctx, step);
      const ep = stub.getEntrypoint("WeirHookEntrypoint");
      const res = await withTimeout(ep.runAuth(safeAuthPayload), step.timeout_ms || 40);
      const elapsed = Number((performance.now() - t0).toFixed(3));
      const dec = res?.decision || "abstain";
      timings.push({ id: step.name, mode: step.mode, duration_ms: elapsed, outcome: dec, max_batch_ms: 0, error: "" });

      if (dec === "reject") {
        finalDecision = {
          ...finalDecision,
          decision: "reject",
          status: res.status || 403,
          reason: res.reason || "Rejected by auth interceptor",
        };
        break;
      }
      if (dec === "allow") {
        finalDecision = {
          decision: "allow",
          status: 200,
          reason: "",
          user: res.user || finalDecision.user,
          groups: Array.isArray(res.groups) ? res.groups : finalDecision.groups,
          upstream_auth_header: res.upstream_auth_header || finalDecision.upstream_auth_header,
          upstream_auth_value: res.upstream_auth_value || finalDecision.upstream_auth_value,
        };
      }
    } catch (err) {
      const elapsed = Number((performance.now() - t0).toFixed(3));
      const outcome = step.failure === "fail_closed" ? "fail_closed" : "fail_open";
      timings.push({ id: step.name, mode: step.mode, duration_ms: elapsed, outcome, max_batch_ms: 0, error: String(err) });
      if (step.failure === "fail_closed") {
        finalDecision = {
          ...finalDecision,
          decision: "reject",
          status: 503,
          reason: `auth interceptor '${step.name}' failed: ${String(err)}`,
        };
        break;
      }
    }
  }

  return Response.json({ ...finalDecision, timings });
}

async function handlePre(body, env, ctx) {
  const timings = [];
  let currentReq = { ...body.request };
  let mutated = false;
  let rawBodyMutated = false;
  let elapsedInlineBudget = 0;
  const budgetMs = body.inline_budget_ms || 150;

  // Fire tap interceptors asynchronously on an immutable snapshot with zero impact on TTFT
  const preTapSnapshot = structuredClone(currentReq);
  for (const tapStep of body.tap_steps || []) {
    ctx.waitUntil((async () => {
      try {
        const stub = loadDynamicWorker(env, ctx, tapStep);
        const ep = stub.getEntrypoint("WeirHookEntrypoint");
        await withTimeout(ep.runPre({ request: preTapSnapshot, principal: body.principal }), tapStep.timeout_ms || 1500);
      } catch (err) {
        console.warn(JSON.stringify({ event: "weir.tap.error", stage: "pre", interceptor: tapStep.name, error: String(err) }));
      }
    })());
  }

  for (const step of body.inline_steps || []) {
    if (elapsedInlineBudget >= budgetMs) {
      const outcome = step.failure === "fail_closed" ? "budget_exceeded" : "fail_open";
      timings.push({ id: step.name, mode: "inline", duration_ms: 0, outcome, max_batch_ms: 0, error: "inline_budget_ms exceeded" });
      if (step.failure === "fail_closed") {
        return Response.json({
          action: "reject",
          status: 503,
          code: "inline_budget_exceeded",
          message: `Inline interceptor budget (${budgetMs}ms) exceeded`,
          mutated_body: "",
          mutated_input_text: "",
          timings,
        });
      }
      continue;
    }

    const t0 = performance.now();
    try {
      const stub = loadDynamicWorker(env, ctx, step);
      const ep = stub.getEntrypoint("WeirHookEntrypoint");
      const res = await withTimeout(
        ep.runPre({ request: currentReq, principal: body.principal }),
        step.timeout_ms || 50,
      );
      const elapsed = Number((performance.now() - t0).toFixed(3));
      elapsedInlineBudget += elapsed;

      const canMutate = Boolean(step.manifest?.capabilities?.mutate);
      const action = res?.action || "pass";

      if ((action === "reject" || action === "mutate") && !canMutate) {
        timings.push({ id: step.name, mode: "inline", duration_ms: elapsed, outcome: "pass", max_batch_ms: 0, error: "mutate capability denied" });
        continue;
      }

      timings.push({ id: step.name, mode: "inline", duration_ms: elapsed, outcome: action, max_batch_ms: 0, error: "" });

      if (action === "reject") {
        return Response.json({
          action: "reject",
          status: res.status || 403,
          code: res.code || "policy_rejected",
          message: res.message || "Rejected by pre-inference interceptor",
          mutated_body: "",
          mutated_input_text: "",
          timings,
        });
      }
      if (action === "mutate") {
        mutated = true;
        if (typeof res.raw_body === "string" && res.raw_body.length > 0) {
          currentReq.raw_body = res.raw_body;
          rawBodyMutated = true;
        }
        if (typeof res.input_text === "string") {
          currentReq.input_text = res.input_text;
        }
      }
    } catch (err) {
      const elapsed = Number((performance.now() - t0).toFixed(3));
      elapsedInlineBudget += elapsed;
      const outcome = step.failure === "fail_closed" ? "fail_closed" : "fail_open";
      timings.push({ id: step.name, mode: "inline", duration_ms: elapsed, outcome, max_batch_ms: 0, error: String(err) });
      if (step.failure === "fail_closed") {
        return Response.json({
          action: "reject",
          status: 503,
          code: "pre_interceptor_error",
          message: `Pre-inference interceptor '${step.name}' failed: ${String(err)}`,
          mutated_body: "",
          mutated_input_text: "",
          timings,
        });
      }
    }
  }

  return Response.json({
    action: mutated ? "mutate" : "pass",
    status: 200,
    code: "",
    message: "",
    mutated_body: rawBodyMutated ? currentReq.raw_body : "",
    mutated_input_text: mutated ? currentReq.input_text : "",
    timings,
  });
}

async function handlePostStream(body, env, ctx) {
  const timings = [];
  let currentEvents = Array.isArray(body.events) ? body.events : [];
  let mutated = false;

  // Fan out tap interceptors asynchronously via ctx.waitUntil() so TTFT & stream speed stay unaffected
  const tapSnapshot = structuredClone(currentEvents);
  for (const tapStep of body.tap_steps || []) {
    ctx.waitUntil((async () => {
      const t0 = performance.now();
      try {
        const stub = loadDynamicWorker(env, ctx, tapStep);
        const ep = stub.getEntrypoint("WeirHookEntrypoint");
        await withTimeout(
          ep.runPost({
            events: tapSnapshot,
            principal: body.principal,
            upstream: body.upstream,
            model: body.model,
            holdback_bytes: 0,
          }),
          tapStep.timeout_ms || 1500,
        );
        console.log(JSON.stringify({
          event: "weir.tap.complete",
          stage: "post",
          interceptor: tapStep.name,
          duration_ms: Number((performance.now() - t0).toFixed(3)),
        }));
      } catch (err) {
        console.warn(JSON.stringify({
          event: "weir.tap.error",
          stage: "post",
          interceptor: tapStep.name,
          error: String(err),
          duration_ms: Number((performance.now() - t0).toFixed(3)),
        }));
      }
    })());
  }

  let elapsedInlineBudget = 0;
  const budgetMs = body.inline_budget_ms || 150;

  for (const step of body.inline_steps || []) {
    if (elapsedInlineBudget >= budgetMs) {
      const outcome = step.failure === "fail_closed" ? "budget_exceeded" : "fail_open";
      timings.push({ id: step.name, mode: "inline", duration_ms: 0, outcome, max_batch_ms: 0, error: "inline_budget_ms exceeded" });
      if (step.failure === "fail_closed") {
        return Response.json({
          aborted: true,
          abort_status: 503,
          abort_code: "inline_budget_exceeded",
          abort_message: `Inline interceptor budget (${budgetMs}ms) exceeded`,
          mutated: false,
          events: [],
          timings,
        });
      }
      continue;
    }

    const t0 = performance.now();
    try {
      const stub = loadDynamicWorker(env, ctx, step);
      const ep = stub.getEntrypoint("WeirHookEntrypoint");
      const res = await withTimeout(
        ep.runPost({
          events: currentEvents,
          principal: body.principal,
          upstream: body.upstream,
          model: body.model,
          holdback_bytes: step.holdback_bytes || 0,
        }),
        step.timeout_ms || 50,
      );
      const elapsed = Number((performance.now() - t0).toFixed(3));
      elapsedInlineBudget += elapsed;
      const canMutate = Boolean(step.manifest?.capabilities?.mutate);

      if (res?.aborted && canMutate) {
        timings.push({ id: step.name, mode: "inline", duration_ms: elapsed, outcome: "abort", max_batch_ms: elapsed, error: "" });
        return Response.json({
          aborted: true,
          abort_status: res.abort_status || 451,
          abort_code: res.abort_code || "policy_violation",
          abort_message: res.abort_message || "Aborted by post-inference interceptor",
          mutated: false,
          events: [],
          timings,
        });
      }

      if (res?.mutated && canMutate && Array.isArray(res.events)) {
        mutated = true;
        currentEvents = res.events;
        timings.push({ id: step.name, mode: "inline", duration_ms: elapsed, outcome: "mutate", max_batch_ms: elapsed, error: "" });
      } else {
        timings.push({ id: step.name, mode: "inline", duration_ms: elapsed, outcome: "pass", max_batch_ms: elapsed, error: "" });
      }
    } catch (err) {
      const elapsed = Number((performance.now() - t0).toFixed(3));
      elapsedInlineBudget += elapsed;
      const outcome = step.failure === "fail_closed" ? "fail_closed" : "fail_open";
      timings.push({ id: step.name, mode: "inline", duration_ms: elapsed, outcome, max_batch_ms: elapsed, error: String(err) });
      if (step.failure === "fail_closed") {
        return Response.json({
          aborted: true,
          abort_status: 503,
          abort_code: "post_interceptor_error",
          abort_message: `Post-inference interceptor '${step.name}' failed: ${String(err)}`,
          mutated: false,
          events: [],
          timings,
        });
      }
    }
  }

  return Response.json({
    aborted: false,
    abort_status: 200,
    abort_code: "",
    abort_message: "",
    mutated,
    events: currentEvents,
    timings,
  });
}
