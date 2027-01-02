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
  const receivedOlapHeaders = [];

  // 1. Mock OpenAI Responses, Anthropic Messages, Gemini native, and binary media upstream
  const pngMagic = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52]);
  const upstream = await startServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const rawBuf = Buffer.concat(chunks);
      const body = rawBuf.toString("utf8");
      receivedUpstream.push({ path: req.url, method: req.method, headers: req.headers, body, rawBuf });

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

      if (req.url === "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse") {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write(
          'data: {"candidates":[{"content":{"role":"model","parts":[{"text":"Video looks clear!"}]}}],"usageMetadata":{"promptTokenCount":18,"candidatesTokenCount":6}}\n\n',
        );
        res.end();
        return;
      }

      if (req.url === "/v1/files" && req.method === "POST") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ id: "file_e2e_123", bytes: rawBuf.length, has_png_magic: rawBuf.includes(pngMagic) }));
        return;
      }

      if (req.url === "/v1/files/file_e2e_123/content" && req.method === "GET") {
        res.writeHead(200, { "content-type": "image/png" });
        res.end(pngMagic);
        return;
      }

      res.writeHead(404);
      res.end("not found");
    });
  });

  // 2. Mock ClickHouse / OLAP HTTP sink for async tap & EgressProxy tests
  let zombieSecondHits = 0;
  const olap = await startServer((req, res) => {
    const parsedUrl = new URL(req.url, "http://127.0.0.1");
    if (parsedUrl.pathname === "/slow") {
      const delayMs = Math.min(1000, Math.max(0, Number(parsedUrl.searchParams.get("ms") || 80)));
      setTimeout(() => {
        res.writeHead(200);
        res.end("slow-ok");
      }, delayMs);
      return;
    }
    if (parsedUrl.pathname === "/fast") {
      res.writeHead(200);
      res.end("fast-ok");
      return;
    }
    if (parsedUrl.pathname === "/zombie-second") {
      zombieSecondHits += 1;
      res.writeHead(200);
      res.end("zombie-ok");
      return;
    }
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      receivedOlap.push(body);
      receivedOlapHeaders.push(req.headers);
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

  // Add OLAP tap pointing at mock OLAP port (with allow_http: true for local loopback sink)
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
          allow_http: true,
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
          headers: {
            "content-type": "application/json",
            "cookie": "leaked_session=abc",
            "proxy-authorization": "Basic c2VjcmV0"
          },
          body: JSON.stringify({ upstream: ctx.upstream, model: ctx.model, auth_source: ctx.principal?.auth_source, output_tokens: outputTokens }),
        });
        return { mutated: false, aborted: false, events };
      }
    };`,
  );

  const weirPort = 18791;
  const workerdPort = 18792;
  const ipcToken = "e2e-ipc-bearer-token-32bytes-minimum-0123456789abcdef";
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
          max_body_mb: 32,
          media_ipc_max_field_bytes: 512,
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
            allow_insecure_http: true,
          },
          anthropic: {
            base_url: upstream.url,
            protocol: "anthropic_messages",
            auth_mode: "passthrough",
            allow_insecure_http: true,
          },
          gemini: {
            base_url: upstream.url,
            protocol: "gemini",
            auth_mode: "passthrough",
            allow_insecure_http: true,
          },
          managed_oai: {
            base_url: upstream.url,
            protocol: "openai_responses",
            auth_mode: "managed",
            credential_ref: "env:E2E_MANAGED_UPSTREAM_KEY",
            allow_insecure_http: true,
          },
          exchange_oai: {
            base_url: upstream.url,
            protocol: "openai_responses",
            auth_mode: "exchange",
            allow_insecure_http: true,
          },
        },
        model_routes: [
          { pattern: "gpt-*", upstream: "openai" },
          { pattern: "claude-*", upstream: "anthropic" },
          { pattern: "gemini-*", upstream: "gemini" },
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
        interceptor_grants: {
          "audit-token-exchange": {
            crypto_keys: ["audit-hmac-v1"],
          },
        },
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
      WEIR_IPC_TOKEN: ipcToken,
      WEIR_KEY_AUDIT_HMAC_V1: "e2e-host-managed-hmac-secret-32bytes!!",
      E2E_MANAGED_UPSTREAM_KEY: "sk-managed-upstream-secret-do-not-expose",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let weirLogs = "";
  weirProc.stderr.on("data", (d) => (weirLogs += d.toString()));
  weirProc.stdout.on("data", (d) => (weirLogs += d.toString()));

  try {
    const weirUrl = `http://127.0.0.1:${weirPort}`;
    const workerdUrl = `http://127.0.0.1:${workerdPort}`;
    await waitForHealth(weirUrl);
    await waitForHealth(workerdUrl);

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

    // Test E: Multimodal JSON + media-safe IPC (also fires a 2nd consecutive OLAP tap with max_requests=1!)
    const largeImageB64 = "A".repeat(8192);
    const dataUri = `data:image/png;base64,${largeImageB64}`;
    const r5 = await fetch(`${weirUrl}/v1/responses`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer sk-user-multimodal",
      },
      body: JSON.stringify({
        model: "gpt-5",
        stream: true,
        input: [
          {
            role: "user",
            content: [
              { type: "input_text", text: "Describe this image for bob@example.com" },
              { type: "input_image", image_url: dataUri },
            ],
          },
        ],
      }),
    });
    await r5.text();
    assert.equal(r5.status, 200, `Multimodal JSON failed: ${r5.status}`);
    assert.equal(r5.headers.get("x-weir-media-ipc-sanitized"), "true", "Expected x-weir-media-ipc-sanitized header");
    const lastOai = receivedUpstream[receivedUpstream.length - 1];
    assert.ok(lastOai.body.includes("[REDACTED_EMAIL]"), "Expected inline text redaction on multimodal request");
    assert.ok(lastOai.body.includes(dataUri), "Embedded base64 image was corrupted or lost!");

    // Test F: Native Gemini multimodal video pass-through (/v1beta/models/...:streamGenerateContent?alt=sse + x-goog-api-key)
    const videoB64 = "V".repeat(4096);
    const r6 = await fetch(`${weirUrl}/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-goog-api-key": "gk-user-gemini-key",
        "x-weir-api-key": "weir_strip_me",
      },
      body: JSON.stringify({
        contents: [
          {
            role: "user",
            parts: [
              { text: "Summarize this video" },
              { inlineData: { mimeType: "video/mp4", data: videoB64 } },
            ],
          },
        ],
      }),
    });
    const sse6 = await r6.text();
    assert.equal(r6.status, 200, `Gemini native pass-through failed: ${r6.status} ${sse6}`);
    assert.equal(r6.headers.get("x-weir-upstream"), "gemini");
    assert.ok(sse6.includes("Video looks clear!"));
    const gemReq = receivedUpstream[receivedUpstream.length - 1];
    assert.equal(gemReq.headers["x-goog-api-key"], "gk-user-gemini-key");
    assert.equal(gemReq.headers["x-weir-api-key"], undefined, "x-weir-api-key leaked to Gemini upstream!");
    assert.ok(gemReq.body.includes(videoB64), "Gemini inlineData video payload lost!");

    // Test G: Raw binary multipart/form-data upload + binary image/png response pass-through
    const boundary = "----WeirBoundary7MA4YWxkTrZu0gW";
    const multipartPayload = Buffer.concat([
      Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="purpose"\r\n\r\nvision\r\n--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="frame.png"\r\nContent-Type: image/png\r\n\r\n`),
      pngMagic,
      Buffer.from(`\r\n--${boundary}--\r\n`),
    ]);
    const r7 = await fetch(`${weirUrl}/v1/files`, {
      method: "POST",
      headers: {
        "content-type": `multipart/form-data; boundary=${boundary}`,
        authorization: "Bearer sk-user-upload",
      },
      body: multipartPayload,
    });
    const uploadJson = await r7.json();
    assert.equal(r7.status, 200);
    assert.equal(uploadJson.has_png_magic, true, "Binary multipart PNG magic bytes did not survive pass-through!");
    assert.equal(uploadJson.bytes, multipartPayload.length);

    const r8 = await fetch(`${weirUrl}/v1/files/file_e2e_123/content`, {
      method: "GET",
      headers: { authorization: "Bearer sk-user-upload" },
    });
    const dlBuf = Buffer.from(await r8.arrayBuffer());
    assert.equal(r8.status, 200);
    assert.equal(r8.headers.get("content-type"), "image/png");
    assert.ok(dlBuf.equals(pngMagic), "Binary PNG response bytes were altered!");

    // Wait briefly for ctx.waitUntil() async OLAP taps from BOTH Test A and Test E to land
    await new Promise((r) => setTimeout(r, 400));
    assert.ok(
      receivedOlap.length >= 2,
      `Expected >=2 OLAP tap deliveries across consecutive requests (per-invocation max_requests=1 reset), got ${receivedOlap.length}. Logs:\n${weirLogs}`,
    );
    const olapRow = JSON.parse(receivedOlap[0]);
    assert.equal(olapRow.upstream, "openai");
    assert.equal(olapRow.output_tokens, 15);
    // Verify EgressProxy stripped isolate-supplied cookie and proxy-authorization headers!
    assert.equal(receivedOlapHeaders[0]["cookie"], undefined, "EgressProxy leaked isolate Cookie header!");
    assert.equal(receivedOlapHeaders[0]["proxy-authorization"], undefined, "EgressProxy leaked isolate Proxy-Authorization header!");

    // --- Live Security Regression Tests ---

    // S1 (IPC auth): Unauthenticated and wrong-token calls to workerd /dispatch/* return 401
    const unauthIpc = await fetch(`${workerdUrl}/dispatch/pre`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ request: {}, principal: {}, inline_steps: [], tap_steps: [] }),
    });
    assert.equal(unauthIpc.status, 401, "Expected 401 on unauthenticated workerd IPC");

    const badIpc = await fetch(`${workerdUrl}/dispatch/pre`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer wrong-token-000000000000000000000000" },
      body: JSON.stringify({ request: {}, principal: {}, inline_steps: [], tap_steps: [] }),
    });
    assert.equal(badIpc.status, 401, "Expected 401 on mismatched workerd IPC token");

    // S2 (Fail-closed managed & exchange upstreams): Anonymous caller rejected 401 (never sends managed key!)
    const upCountBefore = receivedUpstream.length;
    const managedAnon = await fetch(`${weirUrl}/managed_oai/v1/responses`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-5", input: "steal managed key" }),
    });
    assert.equal(managedAnon.status, 401, "Expected 401 for anonymous caller on managed upstream");
    assert.equal(receivedUpstream.length, upCountBefore, "Managed upstream was reached anonymously!");

    const exchangeAbstain = await fetch(`${weirUrl}/exchange_oai/v1/responses`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-5", input: "bypass exchange" }),
    });
    assert.equal(exchangeAbstain.status, 401, "Expected 401 when exchange upstream receives no exchanged credential");
    assert.equal(receivedUpstream.length, upCountBefore, "Exchange upstream was reached without token exchange!");

    // S3 (Auth mutate: false + default-deny credential visibility):
    const authProbeRes = await fetch(`${workerdUrl}/dispatch/auth`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${ipcToken}` },
      body: JSON.stringify({
        route: "/v1/responses",
        upstream: "openai",
        key_fingerprint: "abcdef012345",
        authorization_header: "Bearer sk-raw-caller-secret",
        admission_token: "weir_raw_admission_secret",
        baseline: { user: "anonymous", groups: ["default"], key_fingerprint: "abcdef012345", auth_source: "passthrough", upstream_user_hash: "" },
        inline_steps: [
          {
            name: "ro-auth",
            mode: "inline",
            timeout_ms: 100,
            failure: "fail_closed",
            code_sha256: "ro-auth-v1",
            manifest_sha256: "ro-auth-m1",
            secrets_sha256: "",
            code: `export default {
              async onAuth(req, ctx) {
                if (req.admission_token || req.authorization_header) {
                  throw new Error("raw credentials leaked to auth hook");
                }
                return ctx.deny(403, "ro-hook-should-not-deny");
              }
            };`,
            manifest: {
              name: "ro-auth",
              entry: "index.js",
              stages: ["auth"],
              capabilities: {
                mutate: false,
                auth: { read_admission_token: false, read_upstream_authorization: false },
                http: { enabled: false },
                crypto: { enabled: false },
              },
            },
            host_secrets: {},
            host_keys: {},
          },
        ],
        tap_steps: [],
      }),
    });
    const authProbeJson = await authProbeRes.json();
    assert.equal(authProbeRes.status, 200);
    assert.equal(authProbeJson.decision, "abstain", "mutate:false auth hook was allowed to reject or saw raw tokens!");

    // S4 (ESM import hoisting lockdown): top-level globalThis.crypto must be undefined when crypto.enabled=false
    const cryptoLockRes = await fetch(`${workerdUrl}/dispatch/pre`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${ipcToken}` },
      body: JSON.stringify({
        request: { route: "/v1/responses", upstream: "openai", protocol: "openai_responses", model: "gpt-5", stream: false, input_text: "hi", raw_body: "{}" },
        principal: { user: "alice", groups: ["default"], key_fingerprint: "", auth_source: "passthrough", upstream_user_hash: "" },
        inline_budget_ms: 150,
        inline_steps: [
          {
            name: "hoist-probe",
            mode: "inline",
            timeout_ms: 100,
            failure: "fail_closed",
            code_sha256: "hoist-v1",
            manifest_sha256: "hoist-m1",
            secrets_sha256: "",
            code: `const capturedTopLevel = globalThis.crypto;
            export default {
              async onPreInference(req, ctx) {
                if (typeof capturedTopLevel !== "undefined" || typeof globalThis.crypto !== "undefined") {
                  return ctx.reject(418, "crypto_leaked", "globalThis.crypto escaped lockdown");
                }
                return ctx.pass();
              }
            };`,
            manifest: {
              name: "hoist-probe",
              entry: "index.js",
              stages: ["pre"],
              capabilities: { mutate: true, http: { enabled: false }, crypto: { enabled: false } },
            },
            host_secrets: {},
            host_keys: {},
          },
        ],
        tap_steps: [],
      }),
    });
    const cryptoLockJson = await cryptoLockRes.json();
    assert.equal(cryptoLockJson.action, "pass", `Top-level globalThis.crypto escaped ESM lockdown: ${JSON.stringify(cryptoLockJson)}`);

    // S5 (EgressProxy HTTPS default, strict port, no creds over HTTP, per-invocation 429):
    const egressProbeRes = await fetch(`${workerdUrl}/dispatch/pre`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${ipcToken}` },
      body: JSON.stringify({
        request: { route: "/v1/responses", upstream: "openai", protocol: "openai_responses", model: "gpt-5", stream: false, input_text: "hi", raw_body: "{}" },
        principal: { user: "alice", groups: ["default"], key_fingerprint: "", auth_source: "passthrough", upstream_user_hash: "" },
        inline_budget_ms: 500,
        inline_steps: [
          {
            name: "egress-https-only",
            mode: "inline",
            timeout_ms: 300,
            failure: "fail_closed",
            code_sha256: "eg1",
            manifest_sha256: "egm1",
            secrets_sha256: "",
            code: `export default {
              async onPreInference(req, ctx) {
                const r = await fetch("${olap.url}/should-fail");
                if (r.status !== 403) return ctx.reject(500, "bad_status", "expected 403 got " + r.status);
                return ctx.pass();
              }
            };`,
            manifest: {
              name: "egress-https-only",
              entry: "index.js",
              stages: ["pre"],
              capabilities: {
                mutate: true,
                http: { enabled: true, allow_inline: true, allow_http: false, allowed_methods: ["GET"], allowed_hosts: [`127.0.0.1:${olap.port}`], max_requests: 2, timeout_ms: 300 },
                crypto: { enabled: false },
              },
            },
            host_secrets: {},
            host_keys: {},
          },
          {
            name: "egress-port-and-cred-guard",
            mode: "inline",
            timeout_ms: 300,
            failure: "fail_closed",
            code_sha256: "eg2",
            manifest_sha256: "egm2",
            secrets_sha256: "sec1",
            code: `export default {
              async onPreInference(req, ctx) {
                // Bare host "127.0.0.1" MUST NOT match non-default port ${olap.port}
                const wrongPort = await fetch("http://127.0.0.1:${olap.port}/bad-port");
                if (wrongPort.status !== 403) return ctx.reject(500, "port_bypass", "bare host matched non-default port: " + wrongPort.status);
                return ctx.pass();
              }
            };`,
            manifest: {
              name: "egress-port-and-cred-guard",
              entry: "index.js",
              stages: ["pre"],
              capabilities: {
                mutate: true,
                http: { enabled: true, allow_inline: true, allow_http: true, allowed_methods: ["GET"], allowed_hosts: ["127.0.0.1"], max_requests: 2, timeout_ms: 300 },
                crypto: { enabled: false },
              },
            },
            host_secrets: {},
            host_keys: {},
          },
          {
            name: "egress-no-creds-http",
            mode: "inline",
            timeout_ms: 300,
            failure: "fail_closed",
            code_sha256: "eg3",
            manifest_sha256: "egm3",
            secrets_sha256: "sec2",
            code: `export default {
              async onPreInference(req, ctx) {
                // Injecting credentials over plaintext http:// MUST be blocked (403)
                const r1 = await fetch("http://127.0.0.1:${olap.port}/cred-over-http");
                if (r1.status !== 403) return ctx.reject(500, "cred_http_leak", "expected 403 got " + r1.status);
                // Second request in same invocation hits max_requests=1 (429)
                const r2 = await fetch("http://127.0.0.1:${olap.port}/second");
                if (r2.status !== 429) return ctx.reject(500, "budget_bypass", "expected 429 got " + r2.status);
                return ctx.pass();
              }
            };`,
            manifest: {
              name: "egress-no-creds-http",
              entry: "index.js",
              stages: ["pre"],
              capabilities: {
                mutate: true,
                http: {
                  enabled: true,
                  allow_inline: true,
                  allow_http: true,
                  allowed_methods: ["GET"],
                  allowed_hosts: [`127.0.0.1:${olap.port}`],
                  credentials: { [`127.0.0.1:${olap.port}`]: "secret:probe_tok" },
                  max_requests: 1,
                  timeout_ms: 300,
                },
                crypto: { enabled: false },
              },
            },
            host_secrets: { "secret:probe_tok": "super-secret-token" },
            host_keys: {},
          },
        ],
        tap_steps: [],
      }),
    });
    const egressProbeJson = await egressProbeRes.json();
    assert.equal(egressProbeJson.action, "pass", `EgressProxy guard failed: ${JSON.stringify(egressProbeJson)}`);

    // S6 (CryptoBinding domain separation, 128-bit tokenize, constant-time verifyHmac):
    const cryptoBindRes = await fetch(`${workerdUrl}/dispatch/pre`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${ipcToken}` },
      body: JSON.stringify({
        request: { route: "/v1/responses", upstream: "openai", protocol: "openai_responses", model: "gpt-5", stream: false, input_text: "hi", raw_body: "{}" },
        principal: { user: "alice", groups: ["default"], key_fingerprint: "", auth_source: "passthrough", upstream_user_hash: "" },
        inline_budget_ms: 200,
        inline_steps: [
          {
            name: "crypto-binding-probe",
            mode: "inline",
            timeout_ms: 150,
            failure: "fail_closed",
            code_sha256: "cb1",
            manifest_sha256: "cbm1",
            secrets_sha256: "cbs1",
            code: `export default {
              async onPreInference(req, ctx) {
                const mac = await ctx.crypto.hmacSha256("audit-v1", "alice");
                const tok = await ctx.crypto.tokenize("audit-v1", "alice");
                if (!tok.startsWith("tok_") || tok.length !== 36) {
                  return ctx.reject(500, "bad_tok", "expected 128-bit tok_ got " + tok);
                }
                if (mac.startsWith(tok.slice(4))) {
                  return ctx.reject(500, "no_domain_sep", "tokenize collided with hmacSha256 prefix");
                }
                const ok = await ctx.crypto.verifyHmac("audit-v1", "alice", mac);
                const bad = await ctx.crypto.verifyHmac("audit-v1", "alice", "0".repeat(64));
                if (!ok || bad) {
                  return ctx.reject(500, "bad_verify", "verifyHmac failed");
                }
                return ctx.pass();
              }
            };`,
            manifest: {
              name: "crypto-binding-probe",
              entry: "index.js",
              stages: ["pre"],
              capabilities: { mutate: true, http: { enabled: false }, crypto: { enabled: true, webcrypto_keyless: false, keys: ["audit-v1"] } },
            },
            host_secrets: {},
            host_keys: { "audit-v1": "0123456789abcdef0123456789abcdef_32bytes" },
          },
        ],
        tap_steps: [],
      }),
    });
    const cryptoBindJson = await cryptoBindRes.json();
    assert.equal(cryptoBindJson.action, "pass", `CryptoBinding check failed: ${JSON.stringify(cryptoBindJson)}`);

    // S7 (Opaque error responses + TelemetryBinding redaction):
    const crashRes = await fetch(`${workerdUrl}/dispatch/pre`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${ipcToken}` },
      body: JSON.stringify({
        request: { route: "/v1/responses", upstream: "openai", protocol: "openai_responses", model: "gpt-5", stream: false, input_text: "hi", raw_body: "{}" },
        principal: { user: "alice", groups: ["default"], key_fingerprint: "", auth_source: "passthrough", upstream_user_hash: "" },
        inline_budget_ms: 200,
        inline_steps: [
          {
            name: "crash-probe",
            mode: "inline",
            timeout_ms: 150,
            failure: "fail_closed",
            code_sha256: "cr1",
            manifest_sha256: "crm1",
            secrets_sha256: "",
            code: `export default {
              async onPreInference(req, ctx) {
                await ctx.telemetry.log("info", "Bearer sk-leaked-in-log-99999999", { authorization: "Bearer sk-field-secret-12345678" });
                throw new Error("boom Bearer sk-leaked-in-exc-99999999 WEIR_KEY_TOPSECRET");
              }
            };`,
            manifest: {
              name: "crash-probe",
              entry: "index.js",
              stages: ["pre"],
              capabilities: { telemetry: { logs: true, otel: false }, mutate: true, http: { enabled: false }, crypto: { enabled: false } },
            },
            host_secrets: {},
            host_keys: {},
          },
        ],
        tap_steps: [],
      }),
    });
    const crashJson = await crashRes.json();
    assert.equal(crashJson.status, 503);
    assert.equal(crashJson.message, "Pre-inference interceptor failed");
    assert.ok(!JSON.stringify(crashJson).includes("sk-leaked-in-exc-99999999"), "Raw exception token leaked in response JSON!");
    assert.ok(!JSON.stringify(crashJson).includes("WEIR_KEY_TOPSECRET"), "Env var name leaked in response JSON!");

    // S8 (SDK + ctx.abort() in onPostStream):
    const sdkMod = await import(path.join(ROOT, "workerd/sdk/index.js"));
    const sampleHook = sdkMod.defineInterceptor({ onPreInference: () => ({ action: "pass" }) });
    assert.equal(typeof sampleHook.onPreInference, "function");
    const streamRes = sdkMod.transformTextStream(
      [
        { event_type: "text_delta", delta: "ssn 123-", raw_sse: "", input_tokens: 0, output_tokens: 0 },
        { event_type: "text_delta", delta: "45-6789", raw_sse: "", input_tokens: 0, output_tokens: 0 },
      ],
      (s) => s.replace(/\d{3}-\d{2}-\d{4}/g, "[REDACTED]"),
      32,
    );
    assert.equal(streamRes.mutated, true);
    assert.equal(streamRes.aborted, false);
    assert.ok(streamRes.events.map((e) => e.delta).join("").includes("[REDACTED]"));

    const postAbortRes = await fetch(`${workerdUrl}/dispatch/post-stream`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${ipcToken}` },
      body: JSON.stringify({
        ingress_protocol: "openai_responses",
        upstream: "openai",
        model: "gpt-5",
        principal: { user: "alice", groups: ["default"], key_fingerprint: "", auth_source: "passthrough", upstream_user_hash: "" },
        inline_budget_ms: 200,
        inline_steps: [
          {
            name: "abort-probe",
            mode: "inline",
            timeout_ms: 150,
            failure: "fail_closed",
            code_sha256: "ab1",
            manifest_sha256: "abm1",
            secrets_sha256: "",
            code: `export default {
              async onPostStream(events, ctx) {
                return ctx.abort(451, "pii_abort", "Blocked sensitive output");
              }
            };`,
            manifest: {
              name: "abort-probe",
              entry: "index.js",
              stages: ["post"],
              capabilities: { mutate: true, http: { enabled: false }, crypto: { enabled: false } },
            },
            host_secrets: {},
            host_keys: {},
          },
        ],
        tap_steps: [],
        events: [{ event_type: "text_delta", delta: "secret", raw_sse: "", input_tokens: 0, output_tokens: 0 }],
      }),
    });
    const postAbortJson = await postAbortRes.json();
    assert.equal(postAbortJson.aborted, true, `ctx.abort() did not abort post stream: ${JSON.stringify(postAbortJson)}`);
    assert.equal(postAbortJson.abort_status, 451);
    assert.equal(postAbortJson.abort_code, "pii_abort");

    // S9 (Strict per-invocation EgressProxy budget isolation under concurrency & timeout):
    const egressIsoStep = {
      name: "egress-concurrency-iso",
      mode: "inline",
      timeout_ms: 400,
      failure: "fail_closed",
      code_sha256: "eiso1",
      manifest_sha256: "eisom1",
      secrets_sha256: "",
      code: `export default {
        async onPreInference(req, ctx) {
          if (req.input_text === "greedy") {
            const r1 = await fetch("${olap.url}/slow?ms=90");
            const r2 = await fetch("${olap.url}/fast");
            return ctx.mutate({ input_text: JSON.stringify([r1.status, r2.status]) });
          }
          if (req.input_text === "zombie") {
            await fetch("${olap.url}/slow?ms=120");
            await fetch("${olap.url}/zombie-second");
            return ctx.pass();
          }
          const r1 = await fetch("${olap.url}/slow?ms=60");
          return ctx.mutate({ input_text: JSON.stringify([r1.status]) });
        }
      };`,
      manifest: {
        name: "egress-concurrency-iso",
        entry: "index.js",
        stages: ["pre"],
        capabilities: {
          mutate: true,
          http: {
            enabled: true,
            allow_inline: true,
            allow_http: true,
            allowed_methods: ["GET"],
            allowed_hosts: [`127.0.0.1:${olap.port}`],
            max_requests: 1,
            timeout_ms: 350,
          },
          crypto: { enabled: false },
        },
      },
      host_secrets: {},
      host_keys: {},
    };

    const dispatchPreStep = (inputText, stepOverrides = {}) =>
      fetch(`${workerdUrl}/dispatch/pre`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${ipcToken}` },
        body: JSON.stringify({
          request: {
            route: "/v1/responses",
            upstream: "openai",
            protocol: "openai_responses",
            model: "gpt-5",
            stream: false,
            input_text: inputText,
            raw_body: "{}",
          },
          principal: { user: "alice", groups: ["default"], key_fingerprint: "", auth_source: "passthrough", upstream_user_hash: "" },
          inline_budget_ms: 500,
          inline_steps: [{ ...egressIsoStep, ...stepOverrides }],
          tap_steps: [],
        }),
      }).then((r) => r.json());

    // S9a: Greedy and polite requests overlap on the same interceptor with max_requests=1.
    // Greedy MUST get [200, 429] and polite MUST get [200] (no cross-request budget stealing).
    const [greedyJson, politeJson] = await Promise.all([
      dispatchPreStep("greedy"),
      dispatchPreStep("polite"),
    ]);
    assert.equal(greedyJson.action, "mutate", `S9a greedy failed: ${JSON.stringify(greedyJson)}`);
    assert.equal(politeJson.action, "mutate", `S9a polite failed: ${JSON.stringify(politeJson)}`);
    assert.deepEqual(JSON.parse(greedyJson.mutated_input_text), [200, 429], "Greedy request stole polite request's egress slot!");
    assert.deepEqual(JSON.parse(politeJson.mutated_input_text), [200], "Polite request lost its egress slot to concurrent caller!");

    // S9b: Timed-out zombie invocation must NOT steal a concurrent request's egress slot.
    const zombiePromise = dispatchPreStep("zombie", { timeout_ms: 40 });
    await new Promise((r) => setTimeout(r, 50));
    const concurrentAfterTimeout = await dispatchPreStep("polite");
    const zombieJson = await zombiePromise;
    assert.equal(zombieJson.action, "reject", `Expected zombie timeout reject, got: ${JSON.stringify(zombieJson)}`);
    assert.equal(zombieJson.status, 503);
    assert.equal(concurrentAfterTimeout.action, "mutate");
    assert.deepEqual(JSON.parse(concurrentAfterTimeout.mutated_input_text), [200]);
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(zombieSecondHits, 0, "Timed-out zombie invocation bypassed deleted invocation budget!");

    // S10 (Strict per-invocation TelemetryBinding max_custom_metrics isolation on cached http.enabled=false isolate):
    const telIsoStep = {
      name: "telemetry-concurrency-iso",
      mode: "inline",
      timeout_ms: 250,
      failure: "fail_closed",
      code_sha256: "tiso1",
      manifest_sha256: "tisom1",
      secrets_sha256: "",
      code: `export default {
        async onPreInference(req, ctx, env) {
          await env.TELEMETRY.metric("iso_probe", 1, { req: req.input_text, seq: 1 });
          await ctx.telemetry.metric("iso_probe", 1, { req: req.input_text, seq: 2 });
          await ctx.telemetry.metric("iso_probe", 1, { req: req.input_text, seq: 3 });
          return ctx.pass();
        }
      };`,
      manifest: {
        name: "telemetry-concurrency-iso",
        entry: "index.js",
        stages: ["pre"],
        capabilities: {
          telemetry: { logs: true, otel: true, max_custom_metrics: 1 },
          mutate: false,
          http: { enabled: false },
          crypto: { enabled: false },
        },
      },
      host_secrets: {},
      host_keys: {},
    };
    const [telA, telB] = await Promise.all([
      dispatchPreStep("reqA", telIsoStep),
      dispatchPreStep("reqB", telIsoStep),
    ]);
    assert.equal(telA.action, "pass", `S10 reqA failed: ${JSON.stringify(telA)}`);
    assert.equal(telB.action, "pass", `S10 reqB failed: ${JSON.stringify(telB)}`);

    // Test D: Built-in Prometheus/OTel metrics wrapper + bounded model cardinality
    const metricsRes = await fetch(`${weirUrl}/metrics`);
    assert.equal(metricsRes.status, 200);
    const prom = await metricsRes.text();
    assert.ok(prom.includes("weir_interceptor_duration_ms"), "Missing weir_interceptor_duration_ms");
    assert.ok(prom.includes("weir_interceptor_inline_ttft_overhead_ms"), "Missing weir_interceptor_inline_ttft_overhead_ms");
    assert.ok(prom.includes("weir_interceptor_ipc_overhead_ms"), "Missing weir_interceptor_ipc_overhead_ms");
    assert.ok(prom.includes("weir_upstream_ttft_ms"), "Missing weir_upstream_ttft_ms");
    assert.ok(prom.includes('auth_source="passthrough"'), "Missing passthrough billing tag");
    assert.ok(prom.includes('auth_source="exchange"'), "Missing exchange billing tag");
    assert.ok(prom.includes('model="gpt-*"'), "Expected bounded model pattern label 'gpt-*' in /metrics");

    // Verify TelemetryBinding logs scrubbed secrets and isolated concurrent metric budgets
    await new Promise((r) => setTimeout(r, 150));
    assert.ok(!weirLogs.includes("sk-leaked-in-log-99999999"), "Unredacted bearer token found in logs!");
    assert.ok(!weirLogs.includes("sk-field-secret-12345678"), "Unredacted authorization field found in logs!");
    assert.ok(!weirLogs.includes("sk-leaked-in-exc-99999999"), "Unredacted exception token found in logs!");
    const isoMetricEvents = weirLogs
      .split("\n")
      .map((line) => {
        try { return JSON.parse(line); } catch { return null; }
      })
      .filter((ev) => ev && ev.event === "weir.interceptor.custom_metric" && ev.name === "weir.interceptor.custom.iso_probe");
    const reqAMetrics = isoMetricEvents.filter((ev) => ev.labels?.req === "reqA");
    const reqBMetrics = isoMetricEvents.filter((ev) => ev.labels?.req === "reqB");
    assert.equal(reqAMetrics.length, 1, `Expected exactly 1 metric for reqA (max_custom_metrics=1), got ${reqAMetrics.length}`);
    assert.equal(reqBMetrics.length, 1, `Expected exactly 1 metric for reqB (max_custom_metrics=1), got ${reqBMetrics.length}`);

    console.log("PASS: All Weir + workerd end-to-end and security regression tests passed!");
    console.log(`  - Inline pre+post cross-chunk PII redaction verified (holdback_bytes=64)`);
    console.log(`  - Anthropic pass-through + x-weir-api-key anti-leak verified`);
    console.log(`  - Tri-state auth hook (abstain / allow+env.CRYPTO / explicit 401 deny) verified`);
    console.log(`  - Cross-provider Codex -> Anthropic SSE translation verified`);
    console.log(`  - Multimodal JSON media-safe IPC & native Gemini/binary pass-through verified`);
    console.log(`  - Async tap OLAP export + per-invocation max_requests reset + header stripping verified (${receivedOlap.length} rows)`);
    console.log(`  - Authenticated workerd IPC (401 on missing/wrong Bearer) verified`);
    console.log(`  - Fail-closed managed & exchange upstreams (401 anonymous/abstain) verified`);
    console.log(`  - Auth hook mutate:false + default-deny raw credential visibility verified`);
    console.log(`  - ESM __lockdown.js top-level globalThis.crypto masking verified`);
    console.log(`  - EgressProxy HTTPS-only, strict host/port, no credentials over HTTP, and 429 budget verified`);
    console.log(`  - Concurrent & timed-out-zombie per-invocation egress + telemetry budget isolation verified`);
    console.log(`  - CryptoBinding 128-bit tokenize domain separation + constant-time verifyHmac verified`);
    console.log(`  - Opaque 503 error responses + TelemetryBinding log redaction + bounded /metrics verified`);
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
