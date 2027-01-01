import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { spawn } from "node:child_process";
import assert from "node:assert/strict";

const ROOT = path.resolve(import.meta.dirname, "..");
const WEIR_BIN = path.join(ROOT, "bin", "weir");
const WORKERD_BIN = process.env.WORKERD_BIN || path.join(os.homedir(), ".local", "bin", "workerd");

function startServer(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      resolve({ server: srv, port, url: `http://127.0.0.1:${port}` });
    });
  });
}

async function waitForHealth(url, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`${url}/healthz`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url}/healthz`);
}

async function main() {
  const receivedUpstream = [];
  const receivedOlap = [];

  // 1. Mock OpenAI Responses & Anthropic Messages streaming upstream
  const upstream = await startServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      receivedUpstream.push({ path: req.url, headers: req.headers, body });

      if (req.url === "/v1/responses") {
        res.writeHead(200, { "content-type": "text/event-stream" });
        // Intentionally split an SSN across two SSE chunks to test lookahead holdback!
        res.write(
          'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"Account SSN is 123-"}\n\n',
        );
        res.write(
          'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"45-6789 and key sk-live_abcdef1234567890."}\n\n',
        );
        res.write(
          'event: response.completed\ndata: {"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":22,"output_tokens":15}}}\n\n',
        );
        res.end();
        return;
      }

      if (req.url === "/v1/messages") {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write(
          'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello from Claude!"}}\n\n',
        );
        res.write(
          'event: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":9}}\n\n',
        );
        res.write('event: message_stop\ndata: {"type":"message_stop"}\n\n');
        res.end();
        return;
      }

      res.writeHead(404);
      res.end("not found");
    });
  });

  // 2. Mock ClickHouse / OLAP HTTP sink for async tap test
  const olap = await startServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      receivedOlap.push(body);
      res.writeHead(200);
      res.end("ok");
    });
  });

  // 3. Create isolated temp workspace combining PII inline + auth hook + OLAP tap
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "weir-e2e-"));
  const hooksDir = path.join(tmpDir, "interceptors");
  fs.mkdirSync(hooksDir, { recursive: true });

  // Copy example 02 pii-redactor & example 04 audit-token-exchange
  fs.cpSync(
    path.join(ROOT, "examples/02-inline-pii-redaction/interceptors/pii-redactor"),
    path.join(hooksDir, "pii-redactor"),
    { recursive: true },
  );
  fs.cpSync(
    path.join(ROOT, "examples/04-auth-token-exchange-audit/interceptors/audit-token-exchange"),
    path.join(hooksDir, "audit-token-exchange"),
    { recursive: true },
  );

  // Add OLAP tap pointing at mock OLAP port
  const olapHookDir = path.join(hooksDir, "olap-tap");
  fs.mkdirSync(olapHookDir, { recursive: true });
  fs.writeFileSync(
    path.join(olapHookDir, "manifest.jsonc"),
    JSON.stringify({
      name: "olap-tap",
      entry: "index.js",
      stages: ["post"],
      capabilities: {
        telemetry: { logs: true, otel: true },
        mutate: false,
        http: {
          enabled: true,
          allow_inline: false,
          allowed_methods: ["POST"],
          allowed_hosts: [`127.0.0.1:${olap.port}`],
          max_requests: 1,
          timeout_ms: 1500,
        },
        crypto: { enabled: false },
      },
    }),
  );
  fs.writeFileSync(
    path.join(olapHookDir, "index.js"),
    `export default {
      async onPostStream(events, ctx) {
        let outputTokens = 0;
        for (const ev of events) { if (ev.output_tokens) outputTokens = ev.output_tokens; }
        await fetch("${olap.url}/ingest", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ upstream: ctx.upstream, model: ctx.model, auth_source: ctx.principal?.auth_source, output_tokens: outputTokens }),
        });
        return { mutated: false, aborted: false, events };
      }
    };`,
  );

  const weirPort = 18791;
  const workerdPort = 18792;
  const cfgPath = path.join(tmpDir, "weir.jsonc");
  fs.writeFileSync(
    cfgPath,
    JSON.stringify(
      {
        server: {
          listen: `127.0.0.1:${weirPort}`,
          workerd_addr: `127.0.0.1:${workerdPort}`,
          interceptors_dir: hooksDir,
          inline_budget_ms: 500,
        },
        workerd: {
          binary: WORKERD_BIN,
          external: false,
          dispatcher_path: path.join(ROOT, "workerd", "dispatcher.js"),
          allow_private: true,
          deny_cidrs: ["169.254.0.0/16", "fe80::/10"],
          isolate_memory_mb: 64,
        },
        upstreams: {
          openai: {
            base_url: upstream.url,
            protocol: "openai_responses",
            auth_mode: "passthrough",
          },
          anthropic: {
            base_url: upstream.url,
            protocol: "anthropic_messages",
            auth_mode: "passthrough",
          },
        },
        model_routes: [
          { pattern: "gpt-*", upstream: "openai" },
          { pattern: "claude-*", upstream: "anthropic" },
        ],
        rules: [
          {
            id: "e2e-auth",
            priority: 5,
            match_on: { routes: ["/v1/responses", "/v1/messages"] },
            auth: [
              {
                interceptor: "audit-token-exchange",
                mode: "inline",
                timeout_ms: 100,
                failure: "fail_closed",
              },
            ],
          },
          {
            id: "e2e-pii-and-olap",
            priority: 10,
            match_on: { upstreams: ["openai"] },
            pre: [
              {
                interceptor: "pii-redactor",
                mode: "inline",
                timeout_ms: 100,
                failure: "fail_closed",
              },
            ],
            post: [
              {
                interceptor: "pii-redactor",
                mode: "inline",
                timeout_ms: 100,
                failure: "fail_closed",
                stream: { coalesce_ms: 10, holdback_bytes: 64 },
              },
              {
                interceptor: "olap-tap",
                mode: "tap",
                timeout_ms: 1500,
                failure: "fail_open",
              },
            ],
          },
        ],
      },
      null,
      2,
    ),
  );

  // 4. Launch `weir serve` (supervises local workerd automatically!)
  const weirProc = spawn(WEIR_BIN, ["serve", "--config", cfgPath], {
    cwd: tmpDir,
    detached: true,
    env: {
      ...process.env,
      WEIR_KEY_AUDIT_HMAC_V1: "e2e-host-managed-hmac-secret-32bytes!!",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let weirLogs = "";
  weirProc.stderr.on("data", (d) => (weirLogs += d.toString()));
  weirProc.stdout.on("data", (d) => (weirLogs += d.toString()));

  try {
    const weirUrl = `http://127.0.0.1:${weirPort}`;
    await waitForHealth(weirUrl);
    await waitForHealth(`http://127.0.0.1:${workerdPort}`);

    // Test A: OpenAI Responses API pass-through + pre/post inline PII redaction + async OLAP tap
    const r1 = await fetch(`${weirUrl}/v1/responses`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer sk-user-codex-token",
      },
      body: JSON.stringify({
        model: "gpt-5",
        stream: true,
        input: "Email alice@example.com about my account.",
      }),
    });
    const sse1 = await r1.text();
    assert.equal(r1.status, 200, `Expected 200, got ${r1.status}. Body: ${sse1}\nLogs:\n${weirLogs}`);
    assert.equal(r1.headers.get("x-weir-upstream"), "openai");
    assert.equal(r1.headers.get("x-weir-auth-source"), "passthrough");
    assert.ok(sse1.includes("[REDACTED_SSN]"), `Expected cross-chunk SSN redaction in:\n${sse1}`);
    assert.ok(sse1.includes("[REDACTED_KEY]"), `Expected API key redaction in:\n${sse1}`);
    assert.ok(!sse1.includes("123-45-6789"), "Raw SSN leaked in SSE output!");
    assert.ok(!sse1.includes("sk-live_abcdef1234567890"), "Raw API key leaked in SSE output!");

    // Check pre-inference redacted email BEFORE reaching mock upstream & preserved passthrough auth
    assert.equal(receivedUpstream.length, 1);
    assert.ok(receivedUpstream[0].body.includes("[REDACTED_EMAIL]"), `Pre-hook did not redact email: ${receivedUpstream[0].body}`);
    assert.equal(receivedUpstream[0].headers.authorization, "Bearer sk-user-codex-token");

    // Test B: Anthropic Messages pass-through + dual-header anti-leak (x-weir-api-key stripped!)
    const r2 = await fetch(`${weirUrl}/v1/messages`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-api-key": "sk-ant-user-key",
        "x-weir-api-key": "weir_corp_valid_123",
        "anthropic-beta": "prompt-caching-2024-07-31",
      },
      body: JSON.stringify({
        model: "claude-sonnet-4-6",
        stream: true,
        messages: [{ role: "user", content: "Hi Claude" }],
      }),
    });
    assert.equal(r2.status, 200);
    assert.equal(r2.headers.get("x-weir-upstream"), "anthropic");
    assert.equal(r2.headers.get("x-weir-auth-source"), "exchange");
    const sse2 = await r2.text();
    assert.ok(sse2.includes("Hello from Claude!"));
    assert.equal(receivedUpstream[1].headers["x-weir-api-key"], undefined, "x-weir-api-key leaked upstream!");
    assert.equal(receivedUpstream[1].headers["anthropic-beta"], "prompt-caching-2024-07-31");

    // Test C: Auth hook explicit reject (revoked admission token -> 401, never falls back)
    const r3 = await fetch(`${weirUrl}/v1/responses`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-weir-api-key": "weir_revoked_999",
      },
      body: JSON.stringify({ model: "gpt-5", input: "hello" }),
    });
    assert.equal(r3.status, 401);

    // Test C2: Cross-provider translation (Codex CLI /v1/responses -> Anthropic /v1/messages)
    const r4 = await fetch(`${weirUrl}/v1/responses`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-api-key": "sk-ant-cross-provider",
      },
      body: JSON.stringify({ model: "claude-sonnet-4-6", stream: true, input: "Say hi" }),
    });
    const sse4 = await r4.text();
    assert.equal(r4.status, 200, `Cross-provider failed: ${sse4}`);
    assert.equal(r4.headers.get("x-weir-upstream"), "anthropic");
    assert.ok(sse4.includes("response.output_text.delta"), `Expected OpenAI Responses SSE delta, got:\n${sse4}`);
    assert.ok(sse4.includes("Hello from Claude!"), `Expected translated text, got:\n${sse4}`);

    // Wait briefly for ctx.waitUntil() async OLAP tap to land
    await new Promise((r) => setTimeout(r, 400));
    assert.ok(receivedOlap.length >= 1, `Expected OLAP tap delivery, got ${receivedOlap.length}. Logs:\n${weirLogs}`);
    const olapRow = JSON.parse(receivedOlap[0]);
    assert.equal(olapRow.upstream, "openai");
    assert.equal(olapRow.output_tokens, 15);

    // Test D: Built-in Prometheus/OTel metrics wrapper
    const metricsRes = await fetch(`${weirUrl}/metrics`);
    assert.equal(metricsRes.status, 200);
    const prom = await metricsRes.text();
    assert.ok(prom.includes("weir_interceptor_duration_ms"), "Missing weir_interceptor_duration_ms");
    assert.ok(prom.includes("weir_interceptor_inline_ttft_overhead_ms"), "Missing weir_interceptor_inline_ttft_overhead_ms");
    assert.ok(prom.includes("weir_interceptor_ipc_overhead_ms"), "Missing weir_interceptor_ipc_overhead_ms");
    assert.ok(prom.includes("weir_upstream_ttft_ms"), "Missing weir_upstream_ttft_ms");
    assert.ok(prom.includes('auth_source="passthrough"'), "Missing passthrough billing tag");
    assert.ok(prom.includes('auth_source="exchange"'), "Missing exchange billing tag");

    console.log("PASS: All Weir + workerd end-to-end tests passed!");
    console.log(`  - Inline pre+post cross-chunk PII redaction verified (holdback_bytes=64)`);
    console.log(`  - Anthropic pass-through + x-weir-api-key anti-leak verified`);
    console.log(`  - Tri-state auth hook (abstain / allow+env.CRYPTO / explicit 401 deny) verified`);
    console.log(`  - Async tap OLAP export via EgressProxy verified (${receivedOlap.length} row)`);
    console.log(`  - Built-in /metrics OTel/Prometheus histograms verified`);
  } finally {
    try { process.kill(-weirProc.pid, "SIGTERM"); } catch {}
    upstream.server.close();
    olap.server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("E2E FAILED:", err);
  process.exit(1);
});
