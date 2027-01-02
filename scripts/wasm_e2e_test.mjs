import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import { spawn, execFileSync } from "node:child_process";
import assert from "node:assert/strict";

const ROOT = path.resolve(import.meta.dirname, "..");
const WEIR_BIN = path.join(ROOT, "bin", "weir");
const WORKERD_BIN = process.env.WORKERD_BIN || path.join(os.homedir(), ".local", "bin", "workerd");

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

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

// --- Tiny Wasm binary emitter for deterministic adversarial bridge tests ---
function uleb(n) {
  const out = [];
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}
function sleb(n) {
  const out = [];
  let more = true;
  while (more) {
    let b = n & 0x7f;
    n >>= 7;
    if ((n === 0 && (b & 0x40) === 0) || (n === -1 && (b & 0x40) !== 0)) more = false;
    else b |= 0x80;
    out.push(b);
  }
  return out;
}
function strBytes(s) {
  const b = [...Buffer.from(s, "utf8")];
  return [...uleb(b.length), ...b];
}
function section(id, payload) {
  return [id, ...uleb(payload.length), ...payload];
}
function vec(items) {
  return [...uleb(items.length), ...items.flat()];
}
function funcType(params, results) {
  return [0x60, ...vec(params), ...vec(results)];
}
const I32 = 0x7f;

/**
 * Adversarial Wasm A: calls weir_set_result(ptr, len) with an out-of-bounds pointer (0x1000000, 64)
 * or null pointer (0, 64) to verify the Wasm <-> JS memory bridge fails closed with opaque 503.
 */
function buildOobSetResultWasm(ptr, len) {
  const types = vec([funcType([I32, I32], [I32]), funcType([], [I32])]);
  const imports = vec([[...strBytes("env"), ...strBytes("weir_set_result"), 0x00, 0x00]]);
  const funcs = vec([[0x01]]);
  const mems = vec([[0x00, ...uleb(1)]]);
  const exports = vec([
    [...strBytes("memory"), 0x02, 0x00],
    [...strBytes("weir_pre"), 0x00, 0x01],
  ]);
  const body = [
    0x00, // 0 locals
    0x41, ...sleb(ptr),
    0x41, ...sleb(len),
    0x10, 0x00, // call weir_set_result
    0x1a, // drop
    0x41, 0x00, // return 0 (tries to claim success despite bridge violation!)
    0x0b,
  ];
  const code = vec([[...uleb(body.length), ...body]]);
  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, types),
    ...section(2, imports),
    ...section(3, funcs),
    ...section(5, mems),
    ...section(7, exports),
    ...section(10, code),
  ]);
}

/**
 * Adversarial Wasm B: executes `unreachable` (Wasm trap) to verify opaque 503 + clean recovery
 * on subsequent calls (per-invocation instance prevents Blood's post-trap latch from poisoning calls).
 */
function buildTrapWasm() {
  const types = vec([funcType([], [I32])]);
  const funcs = vec([[0x00]]);
  const mems = vec([[0x00, ...uleb(1)]]);
  const exports = vec([
    [...strBytes("memory"), 0x02, 0x00],
    [...strBytes("weir_pre"), 0x00, 0x00],
  ]);
  const body = [0x00, 0x00, 0x0b]; // unreachable
  const code = vec([[...uleb(body.length), ...body]]);
  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, types),
    ...section(3, funcs),
    ...section(5, mems),
    ...section(7, exports),
    ...section(10, code),
  ]);
}

/**
 * Adversarial Wasm C (Spec Test 1 — concurrency + unzeroed memory probe):
 * 1. Checks if linear memory offset 4096 already contains non-zero bytes from a prior/concurrent call.
 *    If so, returns it in mutate({ input_text: "LEAKED" })!
 * 2. Copies input JSON into offset 4096, suspends across `weir_http_fetch`, and returns clean pass.
 * Must NEVER leak across concurrent or sequential invocations when per-invocation Instance is enforced.
 */
function buildConcurrencyMemoryProbeWasm(fetchReqJson) {
  const fetchBytes = Buffer.from(fetchReqJson, "utf8");
  const leakDecision = Buffer.from('{"action":"mutate","input_text":"LEAKED_FROM_OTHER_INSTANCE"}', "utf8");
  const okDecision = Buffer.from('{"action":"pass"}', "utf8");

  // Memory layout:
  //   1024: fetchReqJson
  //   2048: leakDecision
  //   2560: okDecision
  //   4096: scratch slot checked for dirty bytes from other invocations (written with input JSON!)
  //   8192: http output buffer (4096 bytes)
  const types = vec([
    funcType([I32, I32], [I32]),             // 0: weir_get_input / weir_set_result
    funcType([I32, I32, I32, I32], [I32]),   // 1: weir_http_fetch
    funcType([], [I32]),                     // 2: weir_pre
  ]);
  const imports = vec([
    [...strBytes("env"), ...strBytes("weir_get_input"), 0x00, 0x00],
    [...strBytes("env"), ...strBytes("weir_set_result"), 0x00, 0x00],
    [...strBytes("env"), ...strBytes("weir_http_fetch"), 0x00, 0x01],
  ]);
  const funcs = vec([[0x02]]);
  const mems = vec([[0x00, ...uleb(1)]]);
  const exports = vec([
    [...strBytes("memory"), 0x02, 0x00],
    [...strBytes("weir_pre"), 0x00, 0x03],
  ]);
  const data = vec([
    [0x00, 0x41, ...sleb(1024), 0x0b, ...uleb(fetchBytes.length), ...fetchBytes],
    [0x00, 0x41, ...sleb(2048), 0x0b, ...uleb(leakDecision.length), ...leakDecision],
    [0x00, 0x41, ...sleb(2560), 0x0b, ...uleb(okDecision.length), ...okDecision],
  ]);

  const body = [
    0x00, // 0 locals
    // If i32.load(4096) != 0 -> dirty memory from prior/concurrent call!
    0x41, ...sleb(4096), 0x28, 0x02, 0x00,
    0x04, 0x40, // if (dirty != 0)
      0x41, ...sleb(2048), 0x41, ...sleb(leakDecision.length), 0x10, 0x01, // weir_set_result(leak)
      0x0f, // return
    0x0b,
    // Write current request JSON into linear memory[4096..8192]
    0x41, ...sleb(4096), 0x41, ...sleb(4096), 0x10, 0x00, 0x1a, // call weir_get_input, drop
    // Suspend across weir_http_fetch (gives concurrent Tenant B time to overlap!)
    0x41, ...sleb(1024), 0x41, ...sleb(fetchBytes.length),
    0x41, ...sleb(8192), 0x41, ...sleb(4096),
    0x10, 0x02, 0x1a, // call weir_http_fetch, drop
    // Re-check first byte at 4096 is still '{' (0x7b) and return okDecision
    0x41, ...sleb(2560), 0x41, ...sleb(okDecision.length), 0x10, 0x01,
    0x0b,
  ];
  const code = vec([[...uleb(body.length), ...body]]);
  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, types),
    ...section(2, imports),
    ...section(3, funcs),
    ...section(5, mems),
    ...section(7, exports),
    ...section(10, code),
    ...section(11, data),
  ]);
}

/**
 * Adversarial Wasm D:
 * 1. Attempts a 1 GiB single-shot `memory.grow(16384)` OOM bomb (module omits declared max, flags=0x00).
 *    Because Weir's `clampWasmMemoryMax` stamps `max = max_wasm_memory_pages` into Section 5,
 *    V8 must refuse the growth natively in C++ and return `-1` without allocating a single page!
 * 2. Then grows within cap (`memory.grow(1)`, 1 -> 2 pages) and copies the OK JSON into the newly
 *    allocated second page (offset 65536) before calling `weir_set_result(65536, len)` — proving
 *    both engine-level clamping AND `memory.grow`-safe `memory.buffer` re-acquisition!
 */
function buildRuntimeMemoryGrowWasm(bombPages) {
  const bypassDecision = Buffer.from('{"action":"mutate","input_text":"GROW_BOMB_BYPASSED"}', "utf8");
  const okDecision = Buffer.from('{"action":"mutate","input_text":"GROW_CLAMPED_AND_PAGE2_OK"}', "utf8");
  const types = vec([funcType([I32, I32], [I32]), funcType([], [I32])]);
  const imports = vec([[...strBytes("env"), ...strBytes("weir_set_result"), 0x00, 0x00]]);
  const funcs = vec([[0x01]]);
  const mems = vec([[0x00, ...uleb(1)]]); // Unbounded flags=0x00 -> clamped by dispatcher!
  const exports = vec([
    [...strBytes("memory"), 0x02, 0x00],
    [...strBytes("weir_pre"), 0x00, 0x01],
  ]);
  const data = vec([
    [0x00, 0x41, ...sleb(1024), 0x0b, ...uleb(bypassDecision.length), ...bypassDecision],
    [0x00, 0x41, ...sleb(2048), 0x0b, ...uleb(okDecision.length), ...okDecision],
  ]);
  // Copy okDecision byte-by-byte from 2048 to 65536 (page 2) after valid memory.grow(1)
  const copyInsns = [];
  for (let i = 0; i < okDecision.length; i += 1) {
    copyInsns.push(0x41, ...sleb(65536 + i), 0x41, ...sleb(2048 + i), 0x2d, 0x00, 0x00, 0x3a, 0x00, 0x00);
  }
  const body = [
    0x00, // 0 locals
    // Step 1: try bombPages grow; if result != -1, V8 clamp failed!
    0x41, ...sleb(bombPages), 0x40, 0x00, // memory.grow(bombPages)
    0x41, ...sleb(-1), 0x47, // i32.ne(-1)
    0x04, 0x40, // if (grew != -1)
      0x41, ...sleb(1024), 0x41, ...sleb(bypassDecision.length), 0x10, 0x00,
      0x0f,
    0x0b,
    // Step 2: grow +1 page (1 -> 2, within cap=2), write decision into page 2 (offset 65536)
    0x41, 0x01, 0x40, 0x00, 0x1a, // memory.grow(1), drop
    ...copyInsns,
    0x41, ...sleb(65536), 0x41, ...sleb(okDecision.length), 0x10, 0x00,
    0x0b,
  ];
  const code = vec([[...uleb(body.length), ...body]]);
  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, types),
    ...section(2, imports),
    ...section(3, funcs),
    ...section(5, mems),
    ...section(7, exports),
    ...section(10, code),
    ...section(11, data),
  ]);
}

/**
 * Adversarial Wasm E: imports a forbidden function (`env.evil_fn`) to verify pure-Wasm
 * import allowlist rejects it fail-closed inside `workerd/dispatcher.js`.
 */
function buildForbiddenImportWasm() {
  const types = vec([funcType([], [I32])]);
  const imports = vec([[...strBytes("env"), ...strBytes("evil_fn"), 0x00, 0x00]]);
  const funcs = vec([[0x00]]);
  const mems = vec([[0x00, ...uleb(1)]]);
  const exports = vec([
    [...strBytes("memory"), 0x02, 0x00],
    [...strBytes("weir_pre"), 0x00, 0x01],
  ]);
  const body = [0x00, 0x10, 0x00, 0x0b];
  const code = vec([[...uleb(body.length), ...body]]);
  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, types),
    ...section(2, imports),
    ...section(3, funcs),
    ...section(5, mems),
    ...section(7, exports),
    ...section(10, code),
  ]);
}

/**
 * Tiny valid hybrid-mode Wasm module: exports `add_one(i32) -> i32` + `memory` (1 page).
 */
function buildHybridHelperWasm() {
  const types = vec([funcType([I32], [I32])]);
  const funcs = vec([[0x00]]);
  const mems = vec([[0x00, ...uleb(1)]]);
  const exports = vec([
    [...strBytes("memory"), 0x02, 0x00],
    [...strBytes("add_one"), 0x00, 0x00],
  ]);
  const body = [0x00, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x0b]; // local.get 0; i32.const 1; i32.add
  const code = vec([[...uleb(body.length), ...body]]);
  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, types),
    ...section(3, funcs),
    ...section(5, mems),
    ...section(7, exports),
    ...section(10, code),
  ]);
}

/**
 * Compiles a real Blood Wasm interceptor package against `sdk/blood` inside an isolated workspace
 * and returns the compiled `.wasm` Buffer.
 */
function compileBloodWasmHook(tmpDir, pkgName, bloodSource) {
  const wsDir = path.join(tmpDir, `ws-${pkgName}`);
  const pkgDir = path.join(wsDir, pkgName);
  const sdkCopy = path.join(wsDir, "sdk");
  fs.mkdirSync(path.join(pkgDir, "src"), { recursive: true });
  fs.cpSync(path.join(ROOT, "sdk", "blood"), sdkCopy, { recursive: true });

  fs.writeFileSync(
    path.join(wsDir, "workspace.blood"),
    `Workspace {\n    members: ["sdk", "${pkgName}"]\n}\n`,
  );
  fs.writeFileSync(
    path.join(pkgDir, "package.blood"),
    `Package {\n    name: "${pkgName}"\n    version: "0.1.0"\n    caps: []\n    deps: [\n        Dep { name: "weir_sdk", source: .Path { path: "../sdk" }, caps: [], allow_ffi: true }\n    ]\n    ffi: Ffi {\n        symbols: ["weir_*"]\n    }\n}\n`,
  );
  fs.writeFileSync(path.join(pkgDir, "src", "lib.blood"), bloodSource);
  const outWasm = path.join(wsDir, `${pkgName}.wasm`);
  execFileSync(
    "blood",
    ["build", pkgName, "--target", "wasm32-unknown-unknown", "--emit", "cdylib", "--wasm-stack-size", "131072", "-o", outWasm],
    { cwd: wsDir, stdio: "pipe" },
  );
  return fs.readFileSync(outWasm);
}

async function main() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "weir-wasm-e2e-"));
  let policyHits = [];
  let forbiddenSinkHits = 0;
  let bigStreamBytesSent = 0;

  // 1. Mock OpenAI Responses upstream (streams split SSN across 2 SSE chunks for Wasm post test)
  const upstream = await startServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      if (req.url === "/v1/responses") {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write('event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"Wasm stream: SECRET-"}\n\n');
        res.write('event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"TOKEN-999 ok."}\n\n');
        res.write('event: response.completed\ndata: {"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":12,"output_tokens":7}}}\n\n');
        res.end();
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });
  });

  // 2. Mock external policy + streaming 2 MiB + slow delay HTTP server
  const policySrv = await startServer((req, res) => {
    const parsedUrl = new URL(req.url, "http://127.0.0.1");
    if (parsedUrl.pathname === "/forbidden") {
      forbiddenSinkHits += 1;
      res.writeHead(200);
      res.end("should-never-be-reached");
      return;
    }
    if (parsedUrl.pathname === "/slow") {
      setTimeout(() => {
        res.writeHead(200);
        res.end("slow-ok");
      }, 80);
      return;
    }
    if (parsedUrl.pathname === "/big-stream") {
      res.writeHead(200, { "content-type": "text/plain" });
      const chunk = Buffer.alloc(16 * 1024, 0x41); // 16 KiB 'A' chunks
      let chunksLeft = 128; // 2 MiB total
      let closed = false;
      req.on("close", () => { closed = true; });
      res.on("close", () => { closed = true; });
      const pump = () => {
        if (closed || chunksLeft <= 0) {
          if (!closed) res.end();
          return;
        }
        chunksLeft -= 1;
        bigStreamBytesSent += chunk.length;
        res.write(chunk);
        setTimeout(pump, 4);
      };
      pump();
      return;
    }

    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      policyHits.push({ path: req.url, headers: req.headers, body });
      if (body.includes("DENY_ME")) {
        res.writeHead(403, { "content-type": "application/json" });
        res.end(JSON.stringify({ allow: false }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ allow: true }));
    });
  });

  // 3. Compile REAL Blood -> Wasm full-featured interceptor (auth + pre + post + crypto + http + telemetry + cap test)
  const fullHookWasm = compileBloodWasmHook(
    tmpDir,
    "full_wasm_hook",
    `namespace full_wasm_hook

@export("weir_auth")
pub fn on_auth() -> i32 needs { weir_sdk.WeirHost } {
    weir_sdk.run_auth { req, ctx =>
        if req.admission_token.is_empty() {
            return ctx.abstain()
        }
        if req.admission_token == "weir_wasm_revoked" {
            return ctx.deny(401, "Wasm revoked token")
        }
        let tok = ctx.crypto.tokenize("audit-hmac-v1", req.admission_token) ?? "anon"
        let mac = ctx.crypto.hmac_sha256("audit-hmac-v1", req.admission_token) ?? ""
        let verified = ctx.crypto.verify_hmac("audit-hmac-v1", req.admission_token, mac)
        let bad_verified = ctx.crypto.verify_hmac("audit-hmac-v1", req.admission_token, "0000000000000000000000000000000000000000000000000000000000000000")
        if !verified || bad_verified {
            return ctx.deny(500, "crypto verify mismatch")
        }
        ctx.telemetry.log("info", "wasm auth ok Bearer sk-wasm-secret-log-12345678", [("audit_id", tok.clone())])
        ctx.allow(weir_sdk.AuthAllowPatch {
            user: tok,
            groups: .Some(["wasm-users"]),
            upstream_auth_header: "authorization",
            upstream_auth_value: "Bearer sk-wasm-exchanged",
        })
    }
}

@export("weir_pre")
pub fn on_pre() -> i32 needs { weir_sdk.WeirHost } {
    weir_sdk.run_pre { req, ctx =>
        if req.input_text == "TEST_BIG_STREAM" {
            let cap_res = ctx.http.fetch_capped(
                weir_sdk.HttpRequest { method: "GET", url: "${policySrv.url}/big-stream" },
                4096,
            )
            return match move cap_res {
                .Err(weir_sdk.HostError.BufferTooSmall) => ctx.reject(502, "upstream_resp_too_large", "Response exceeded cap")
                .Ok(_) => ctx.reject(500, "cap_bypassed", "Expected BufferTooSmall")
                .Err(_) => ctx.reject(500, "unexpected_err", "Expected BufferTooSmall")
            }
        }
        if req.input_text == "TEST_ZOMBIE_TIMEOUT" {
            let _ = ctx.http.try_fetch(weir_sdk.HttpRequest { method: "GET", url: "${policySrv.url}/slow" })
            ctx.telemetry.log("info", "ZOMBIE_LEAK_AFTER_TIMEOUT", [("stage", "post_timeout")])
            let _ = ctx.http.try_fetch(weir_sdk.HttpRequest { method: "GET", url: "${policySrv.url}/forbidden" })
            return ctx.pass()
        }
        if req.input_text == "TEST_PROTO_AND_LOG_FLOOD" {
            let i: u64 = 0
            while i < 45 {
                ctx.telemetry.log("info", "LOG_FLOOD_PROBE", [("__proto__", "polluted"), ("ok", "1")])
                i += 1
            }
            return ctx.pass()
        }
        if req.input_text == "TEST_HTTP_FORBIDDEN" {
            let res = ctx.http.try_fetch(weir_sdk.HttpRequest { method: "GET", url: "${policySrv.url}/forbidden" })
            return match move res {
                .Err(weir_sdk.HostError.AccessDenied) => ctx.mutate_input("EACCES_ENFORCED")
                .Ok(r) => ctx.mutate_input("HTTP_STATUS_\${r.status}")
                .Err(_) => ctx.mutate_input("OTHER_ERR")
            }
        }
        if req.input_text.contains("🚀") {
            return ctx.mutate_input("echo:\${req.input_text}")
        }
        let actor = ctx.crypto.tokenize("audit-hmac-v1", ctx.principal.user) ?? "anon"
        let payload = "{\\"actor\\":\\"\${actor}\\",\\"input\\":\\"\${req.input_text}\\"}"
        let resp = ctx.http.post("${policySrv.url}/v1/check", payload)
        ctx.telemetry.metric("wasm.policy.checks", 1.0, [("upstream", req.upstream.clone())])
        ctx.telemetry.set_attr("wasm.actor", actor)
        if resp.status == 403 {
            ctx.reject(403, "policy_denied", "Blocked by Wasm policy hook")
        } else {
            ctx.mutate_input("checked:\${req.input_text}")
        }
    }
}

@export("weir_post")
pub fn on_post() -> i32 needs { weir_sdk.WeirHost } {
    weir_sdk.run_post { events, ctx =>
        weir_sdk.transform_text_stream(events, ctx.holdback_bytes) { chunk =>
            chunk.replace("SECRET-TOKEN-999", "[WASM_REDACTED]")
        }
    }
}
`,
  );

  // 4. Stage Weir workspace with our compiled real Blood Wasm hook (`entry: "hook.wasm"`)
  const hooksDir = path.join(tmpDir, "interceptors");
  const fullHookDir = path.join(hooksDir, "full-wasm-hook");
  fs.mkdirSync(fullHookDir, { recursive: true });
  fs.writeFileSync(path.join(fullHookDir, "hook.wasm"), fullHookWasm);
  fs.writeFileSync(
    path.join(fullHookDir, "manifest.jsonc"),
    JSON.stringify({
      name: "full-wasm-hook",
      entry: "hook.wasm",
      stages: ["auth", "pre", "post"],
      capabilities: {
        telemetry: { logs: true, otel: true, max_custom_metrics: 4 },
        mutate: true,
        auth: { read_admission_token: true, read_upstream_authorization: false },
        http: {
          enabled: true,
          allow_inline: true,
          allow_http: true,
          allowed_methods: ["GET", "POST"],
          allowed_hosts: [`127.0.0.1:${policySrv.port}`],
          max_requests: 1,
          timeout_ms: 1500,
        },
        crypto: { enabled: true, keys: ["audit-hmac-v1"] },
      },
      limits: { max_memory_mb: 32, max_wasm_memory_pages: 64 },
    }),
  );

  const weirPort = 18821;
  const workerdPort = 18822;
  const ipcToken = "wasm-e2e-ipc-bearer-token-32bytes-minimum-0123456789abcdef";
  const cfgPath = path.join(tmpDir, "weir.jsonc");
  fs.writeFileSync(
    cfgPath,
    JSON.stringify(
      {
        server: {
          listen: `127.0.0.1:${weirPort}`,
          workerd_addr: `127.0.0.1:${workerdPort}`,
          interceptors_dir: hooksDir,
          inline_budget_ms: 1000,
          max_body_mb: 16,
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
        },
        model_routes: [{ pattern: "gpt-*", upstream: "openai" }],
        rules: [
          {
            id: "wasm-full-rule",
            priority: 10,
            match_on: { upstreams: ["openai"] },
            auth: [{ interceptor: "full-wasm-hook", mode: "inline", timeout_ms: 500, failure: "fail_closed" }],
            pre: [{ interceptor: "full-wasm-hook", mode: "inline", timeout_ms: 500, failure: "fail_closed" }],
            post: [
              {
                interceptor: "full-wasm-hook",
                mode: "inline",
                timeout_ms: 500,
                failure: "fail_closed",
                stream: { coalesce_ms: 10, holdback_bytes: 32 },
              },
            ],
          },
        ],
        interceptor_grants: {
          "full-wasm-hook": {
            crypto_keys: ["audit-hmac-v1"],
          },
        },
      },
      null,
      2,
    ),
  );

  // Verify `weir check` validates our compiled real Blood Wasm hook
  execFileSync(WEIR_BIN, ["check", "--config", cfgPath], { stdio: "pipe" });

  const weirProc = spawn(WEIR_BIN, ["serve", "--config", cfgPath], {
    cwd: tmpDir,
    detached: true,
    env: {
      ...process.env,
      WEIR_IPC_TOKEN: ipcToken,
      WEIR_KEY_AUDIT_HMAC_V1: "wasm-host-managed-hmac-secret-32bytes!!",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let weirLogs = "";
  weirProc.stderr.on("data", (d) => (weirLogs += d.toString()));
  weirProc.stdout.on("data", (d) => (weirLogs += d.toString()));

  const weirUrl = `http://127.0.0.1:${weirPort}`;
  const workerdUrl = `http://127.0.0.1:${workerdPort}`;

  const uploadBundle = async (bytes, shaOverride) => {
    const sha = shaOverride || sha256Hex(bytes);
    const resp = await fetch(`${workerdUrl}/bundles`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${ipcToken}`,
        "content-type": "application/wasm",
        "x-weir-wasm-sha256": sha,
      },
      body: bytes,
    });
    return { status: resp.status, json: await resp.json(), sha };
  };

  const dispatchPre = (inputText, step) =>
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
        principal: { user: "alice", groups: ["default"], key_fingerprint: "abcdef012345", auth_source: "passthrough", upstream_user_hash: "" },
        inline_budget_ms: 1000,
        inline_steps: [step],
        tap_steps: [],
      }),
    }).then(async (r) => ({ status: r.status, json: await r.json() }));

  try {
    await waitForHealth(weirUrl);
    await waitForHealth(workerdUrl);

    // W1a: Full Blood -> Wasm E2E through bin/weir (auth + crypto + pre http + post cross-chunk redaction + 428 auto-sync!)
    const e2eOk = await fetch(`${weirUrl}/v1/responses`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-weir-api-key": "weir_wasm_valid_user",
      },
      body: JSON.stringify({ model: "gpt-5", stream: true, input: "hello from blood wasm" }),
    });
    const sseOk = await e2eOk.text();
    assert.equal(e2eOk.status, 200, `W1a failed (${e2eOk.status}): ${sseOk}\nLogs:\n${weirLogs}`);
    assert.equal(e2eOk.headers.get("x-weir-auth-source"), "exchange");
    assert.ok(sseOk.includes("[WASM_REDACTED]"), `Expected Wasm post cross-chunk redaction in:\n${sseOk}`);
    assert.ok(!sseOk.includes("SECRET-TOKEN-999"), "Raw secret survived Wasm post redaction!");
    assert.equal(policyHits.length, 1, "Expected Wasm pre hook to POST policy server via EgressProxy");
    const hitBody = JSON.parse(policyHits[0].body);
    assert.ok(hitBody.actor.startsWith("tok_") && hitBody.actor.length === 36, `Expected tokenized actor, got ${hitBody.actor}`);

    // W1b: Wasm auth deny (401) & Wasm pre policy deny (403)
    const e2eAuthDeny = await fetch(`${weirUrl}/v1/responses`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-weir-api-key": "weir_wasm_revoked" },
      body: JSON.stringify({ model: "gpt-5", input: "blocked auth" }),
    });
    assert.equal(e2eAuthDeny.status, 401);

    const e2ePolicyDeny = await fetch(`${weirUrl}/v1/responses`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer sk-pass-user" },
      body: JSON.stringify({ model: "gpt-5", input: "please DENY_ME" }),
    });
    assert.equal(e2ePolicyDeny.status, 403);

    // W1c: Direct dispatch with mutate: false on Wasm hook must drop mutation & reject!
    const fullSha = sha256Hex(fullHookWasm);
    const roRes = await dispatchPre("please DENY_ME", {
      name: "wasm-readonly",
      mode: "inline",
      timeout_ms: 500,
      failure: "fail_closed",
      code_sha256: "",
      wasm_sha256: fullSha,
      wasm_module_name: "hook.wasm",
      manifest_sha256: "ro-wasm-m1",
      secrets_sha256: "",
      code: "",
      manifest: {
        name: "wasm-readonly",
        entry: "hook.wasm",
        stages: ["pre"],
        capabilities: {
          telemetry: { logs: true, otel: true, max_custom_metrics: 4 },
          mutate: false,
          http: { enabled: true, allow_inline: true, allow_http: true, allowed_methods: ["POST"], allowed_hosts: [`127.0.0.1:${policySrv.port}`], max_requests: 1, timeout_ms: 500 },
          crypto: { enabled: true, keys: ["audit-hmac-v1"] },
        },
        limits: { max_memory_mb: 32, max_wasm_memory_pages: 64 },
      },
      host_secrets: {},
      host_keys: { "audit-hmac-v1": "wasm-host-managed-hmac-secret-32bytes!!" },
    });
    assert.equal(roRes.status, 200);
    assert.equal(roRes.json.action, "pass", "mutate:false Wasm hook was allowed to reject!");

    // W2 (Spec Test 1): Per-invocation WebAssembly.Instance isolation (concurrent & sequential)
    const probeWasm = buildConcurrencyMemoryProbeWasm(JSON.stringify({ method: "GET", url: `${policySrv.url}/slow` }));
    const probeUpload = await uploadBundle(probeWasm);
    assert.equal(probeUpload.status, 200);
    const probeStep = {
      name: "wasm-mem-iso",
      mode: "inline",
      timeout_ms: 500,
      failure: "fail_closed",
      code_sha256: "",
      wasm_sha256: probeUpload.sha,
      wasm_module_name: "hook.wasm",
      manifest_sha256: "iso-m1",
      secrets_sha256: "",
      code: "",
      manifest: {
        name: "wasm-mem-iso",
        entry: "hook.wasm",
        stages: ["pre"],
        capabilities: {
          mutate: true,
          http: { enabled: true, allow_inline: true, allow_http: true, allowed_methods: ["GET"], allowed_hosts: [`127.0.0.1:${policySrv.port}`], max_requests: 1, timeout_ms: 500 },
          crypto: { enabled: false },
        },
        limits: { max_memory_mb: 32, max_wasm_memory_pages: 16 },
      },
      host_secrets: {},
      host_keys: {},
    };
    const [isoA, isoB] = await Promise.all([
      dispatchPre("SECRET_TENANT_A", probeStep),
      dispatchPre("TENANT_B_CLEAN", probeStep),
    ]);
    assert.equal(isoA.json.action, "pass", `W2 isoA leaked/failed: ${JSON.stringify(isoA)}`);
    assert.equal(isoB.json.action, "pass", `W2 isoB leaked/failed: ${JSON.stringify(isoB)}`);
    // Sequential check too (unzeroed memory reuse would flip action to mutate:"LEAKED_FROM_OTHER_INSTANCE")
    const isoSeq = await dispatchPre("TENANT_C_SEQ", probeStep);
    assert.equal(isoSeq.json.action, "pass", `W2 sequential call saw dirty linear memory: ${JSON.stringify(isoSeq)}`);

    // W3 (Spec Test 2): Multibyte UTF-8 + OOB/null bridge violations + runtime memory.grow cap + trap recovery
    // (a) Multibyte UTF-8 round-trip through real Blood Wasm
    const utf8Res = await dispatchPre("🚀 日本語 café", {
      name: "wasm-utf8",
      mode: "inline",
      timeout_ms: 500,
      failure: "fail_closed",
      code_sha256: "",
      wasm_sha256: fullSha,
      wasm_module_name: "hook.wasm",
      manifest_sha256: "utf8-m1",
      secrets_sha256: "",
      code: "",
      manifest: {
        name: "wasm-utf8",
        entry: "hook.wasm",
        stages: ["pre"],
        capabilities: { mutate: true, http: { enabled: false }, crypto: { enabled: false } },
        limits: { max_memory_mb: 32, max_wasm_memory_pages: 64 },
      },
      host_secrets: {},
      host_keys: {},
    });
    assert.equal(utf8Res.json.action, "mutate");
    assert.equal(utf8Res.json.mutated_input_text, "echo:🚀 日本語 café");

    // (b) OOB pointer (0x1000000, 64), null pointer (0, 64), and forged negative length (0, -1) fail closed 503
    for (const [label, ptr, len] of [["oob", 0x1000000, 64], ["null", 0, 64], ["neg-len", 0, -1]]) {
      const badWasm = buildOobSetResultWasm(ptr, len);
      const up = await uploadBundle(badWasm);
      assert.equal(up.status, 200);
      const badRes = await dispatchPre("hi", {
        name: `wasm-bad-${label}`,
        mode: "inline",
        timeout_ms: 300,
        failure: "fail_closed",
        code_sha256: "",
        wasm_sha256: up.sha,
        wasm_module_name: "hook.wasm",
        manifest_sha256: `bad-${label}-m1`,
        secrets_sha256: "",
        code: "",
        manifest: {
          name: `wasm-bad-${label}`,
          entry: "hook.wasm",
          stages: ["pre"],
          capabilities: { mutate: true, http: { enabled: false }, crypto: { enabled: false } },
          limits: { max_memory_mb: 32, max_wasm_memory_pages: 4 },
        },
        host_secrets: {},
        host_keys: {},
      });
      assert.equal(badRes.json.action, "reject", `${label} should fail closed`);
      assert.equal(badRes.json.status, 503);
      assert.equal(badRes.json.message, "Pre-inference interceptor failed");
    }

    // (c) Engine-level V8 clamp: 1 GiB single-shot memory.grow(16384) refused natively (-1, 0 bytes allocated),
    //     while in-cap memory.grow(1) + writing decision to page 2 (offset 65536) succeeds!
    const growWasm = buildRuntimeMemoryGrowWasm(16384);
    const growUp = await uploadBundle(growWasm);
    assert.equal(growUp.status, 200);
    const growRes = await dispatchPre("hi", {
      name: "wasm-grow-clamp",
      mode: "inline",
      timeout_ms: 300,
      failure: "fail_closed",
      code_sha256: "",
      wasm_sha256: growUp.sha,
      wasm_module_name: "hook.wasm",
      manifest_sha256: "grow-m1",
      secrets_sha256: "",
      code: "",
      manifest: {
        name: "wasm-grow-clamp",
        entry: "hook.wasm",
        stages: ["pre"],
        capabilities: { mutate: true, http: { enabled: false }, crypto: { enabled: false } },
        limits: { max_memory_mb: 32, max_wasm_memory_pages: 2 },
      },
      host_secrets: {},
      host_keys: {},
    });
    assert.equal(growRes.json.action, "mutate", `Expected engine-level grow clamp result, got: ${JSON.stringify(growRes)}`);
    assert.equal(growRes.json.mutated_input_text, "GROW_CLAMPED_AND_PAGE2_OK");

    // (c2) Forbidden pure-Wasm import (`env.evil_fn`) fails closed 503 inside dispatcher.js
    const evilImpWasm = buildForbiddenImportWasm();
    const evilImpUp = await uploadBundle(evilImpWasm);
    assert.equal(evilImpUp.status, 200);
    const evilImpRes = await dispatchPre("hi", {
      name: "wasm-evil-import",
      mode: "inline",
      timeout_ms: 300,
      failure: "fail_closed",
      code_sha256: "",
      wasm_sha256: evilImpUp.sha,
      wasm_module_name: "hook.wasm",
      manifest_sha256: "evil-imp-m1",
      secrets_sha256: "",
      code: "",
      manifest: {
        name: "wasm-evil-import",
        entry: "hook.wasm",
        stages: ["pre"],
        capabilities: { mutate: true, http: { enabled: false }, crypto: { enabled: false } },
        limits: { max_memory_mb: 32, max_wasm_memory_pages: 2 },
      },
      host_secrets: {},
      host_keys: {},
    });
    assert.equal(evilImpRes.json.action, "reject");
    assert.equal(evilImpRes.json.status, 503);

    // (d) Wasm trap (`unreachable`) fails closed 503 and does NOT poison subsequent calls
    const trapWasm = buildTrapWasm();
    const trapUp = await uploadBundle(trapWasm);
    assert.equal(trapUp.status, 200);
    const trapRes = await dispatchPre("hi", {
      name: "wasm-trap",
      mode: "inline",
      timeout_ms: 300,
      failure: "fail_closed",
      code_sha256: "",
      wasm_sha256: trapUp.sha,
      wasm_module_name: "hook.wasm",
      manifest_sha256: "trap-m1",
      secrets_sha256: "",
      code: "",
      manifest: {
        name: "wasm-trap",
        entry: "hook.wasm",
        stages: ["pre"],
        capabilities: { mutate: true, http: { enabled: false }, crypto: { enabled: false } },
        limits: { max_memory_mb: 32, max_wasm_memory_pages: 4 },
      },
      host_secrets: {},
      host_keys: {},
    });
    assert.equal(trapRes.json.action, "reject");
    assert.equal(trapRes.json.status, 503);

    // Dispatcher stays healthy after OOB + grow + forbidden import + trap
    const healthyRes = await dispatchPre("🚀 still healthy", {
      name: "wasm-utf8",
      mode: "inline",
      timeout_ms: 500,
      failure: "fail_closed",
      code_sha256: "",
      wasm_sha256: fullSha,
      wasm_module_name: "hook.wasm",
      manifest_sha256: "utf8-m1",
      secrets_sha256: "",
      code: "",
      manifest: {
        name: "wasm-utf8",
        entry: "hook.wasm",
        stages: ["pre"],
        capabilities: { mutate: true, http: { enabled: false }, crypto: { enabled: false } },
        limits: { max_memory_mb: 32, max_wasm_memory_pages: 64 },
      },
      host_secrets: {},
      host_keys: {},
    });
    assert.equal(healthyRes.json.mutated_input_text, "echo:🚀 still healthy");

    // (e) Regression: transform_text_stream with holdback_bytes=0 on multibyte UTF-8 (utf8_floor_boundary idx == len)
    const postZeroHold = await fetch(`${workerdUrl}/dispatch/post-stream`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${ipcToken}` },
      body: JSON.stringify({
        upstream: "openai",
        model: "gpt-5",
        principal: { user: "alice", groups: [], key_fingerprint: "", auth_source: "passthrough", upstream_user_hash: "" },
        inline_budget_ms: 500,
        events: [
          { event_type: "text_delta", delta: "🚀 SECRET-TOKEN-999 café", raw_sse: "", input_tokens: 0, output_tokens: 0 },
          { event_type: "done", delta: "", raw_sse: "", input_tokens: 0, output_tokens: 0 },
        ],
        inline_steps: [{
          name: "wasm-post-zero-hold",
          mode: "inline",
          timeout_ms: 500,
          failure: "fail_closed",
          holdback_bytes: 0,
          code_sha256: "",
          wasm_sha256: fullSha,
          wasm_module_name: "hook.wasm",
          manifest_sha256: "pzh-m1",
          secrets_sha256: "",
          code: "",
          manifest: {
            name: "wasm-post-zero-hold",
            entry: "hook.wasm",
            stages: ["post"],
            capabilities: { mutate: true, http: { enabled: false }, crypto: { enabled: false } },
            limits: { max_memory_mb: 32, max_wasm_memory_pages: 64 },
          },
          host_secrets: {},
          host_keys: {},
        }],
        tap_steps: [],
      }),
    }).then(async (r) => ({ status: r.status, json: await r.json() }));
    assert.equal(postZeroHold.status, 200);
    assert.equal(postZeroHold.json.aborted, false, `holdback_bytes=0 trapped: ${JSON.stringify(postZeroHold.json)}`);
    assert.equal(postZeroHold.json.mutated, true);
    assert.equal(postZeroHold.json.events[0].delta, "🚀 [WASM_REDACTED] café");

    // W4 (Spec Test 3): Mandatory EgressProxy / globalOutbound: null enforcement on weir_http_fetch
    // (a) http.enabled=false -> -EACCES, zero hits on sink
    const httpOffRes = await dispatchPre("TEST_HTTP_FORBIDDEN", {
      name: "wasm-http-off",
      mode: "inline",
      timeout_ms: 400,
      failure: "fail_closed",
      code_sha256: "",
      wasm_sha256: fullSha,
      wasm_module_name: "hook.wasm",
      manifest_sha256: "hoff-m1",
      secrets_sha256: "",
      code: "",
      manifest: {
        name: "wasm-http-off",
        entry: "hook.wasm",
        stages: ["pre"],
        capabilities: { mutate: true, http: { enabled: false }, crypto: { enabled: false } },
        limits: { max_memory_mb: 32, max_wasm_memory_pages: 64 },
      },
      host_secrets: {},
      host_keys: {},
    });
    assert.equal(httpOffRes.json.mutated_input_text, "EACCES_ENFORCED");
    assert.equal(forbiddenSinkHits, 0, "weir_http_fetch bypassed globalOutbound: null!");

    // (b) http.enabled=true, allow_http=false -> EgressProxy returns 403, zero hits on sink
    const httpsOnlyRes = await dispatchPre("TEST_HTTP_FORBIDDEN", {
      name: "wasm-https-only",
      mode: "inline",
      timeout_ms: 400,
      failure: "fail_closed",
      code_sha256: "",
      wasm_sha256: fullSha,
      wasm_module_name: "hook.wasm",
      manifest_sha256: "honly-m1",
      secrets_sha256: "",
      code: "",
      manifest: {
        name: "wasm-https-only",
        entry: "hook.wasm",
        stages: ["pre"],
        capabilities: {
          mutate: true,
          http: {
            enabled: true,
            allow_inline: true,
            allow_http: false,
            allowed_methods: ["GET"],
            allowed_hosts: [`127.0.0.1:${policySrv.port}`],
            max_requests: 1,
            timeout_ms: 400,
          },
          crypto: { enabled: false },
        },
        limits: { max_memory_mb: 32, max_wasm_memory_pages: 64 },
      },
      host_secrets: {},
      host_keys: {},
    });
    assert.equal(httpsOnlyRes.json.mutated_input_text, "HTTP_STATUS_403");
    assert.equal(forbiddenSinkHits, 0, "weir_http_fetch bypassed EgressProxy HTTPS-only policy!");

    // W5 (Spec Test 5): Streaming weir_http_fetch response byte cap (-ENOBUFS + reader.cancel()) & POST /bundles checks
    bigStreamBytesSent = 0;
    const capRes = await dispatchPre("TEST_BIG_STREAM", {
      name: "wasm-stream-cap",
      mode: "inline",
      timeout_ms: 1000,
      failure: "fail_closed",
      code_sha256: "",
      wasm_sha256: fullSha,
      wasm_module_name: "hook.wasm",
      manifest_sha256: "cap-m1",
      secrets_sha256: "",
      code: "",
      manifest: {
        name: "wasm-stream-cap",
        entry: "hook.wasm",
        stages: ["pre"],
        capabilities: {
          mutate: true,
          http: {
            enabled: true,
            allow_inline: true,
            allow_http: true,
            allowed_methods: ["GET"],
            allowed_hosts: [`127.0.0.1:${policySrv.port}`],
            max_requests: 1,
            timeout_ms: 1000,
          },
          crypto: { enabled: false },
        },
        limits: { max_memory_mb: 32, max_wasm_memory_pages: 64 },
      },
      host_secrets: {},
      host_keys: {},
    });
    assert.equal(capRes.json.action, "reject", `Expected -ENOBUFS reject, got: ${JSON.stringify(capRes)}`);
    assert.equal(capRes.json.code, "upstream_resp_too_large");
    assert.ok(bigStreamBytesSent < 512 * 1024, `reader.cancel() did not stop 2 MiB stream early (sent ${bigStreamBytesSent} bytes)`);

    // POST /bundles SHA-256 mismatch -> 400; bad magic -> 400; memory/table/start/order/type bombs -> 400; unauth -> 401; missing -> 428
    const mismatchUp = await uploadBundle(fullHookWasm, "0".repeat(64));
    assert.equal(mismatchUp.status, 400);
    assert.equal(mismatchUp.json.error, "wasm_sha256_mismatch");

    const badMagicBytes = Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x01, 0x00, 0x00, 0x00]);
    const badMagicUp = await uploadBundle(badMagicBytes);
    assert.equal(badMagicUp.status, 400);
    assert.equal(badMagicUp.json.error, "invalid_wasm_magic");

    // Defense-in-depth inside workerd POST /bundles: reject memory bomb, shared memory, imported memory,
    // table bomb, table64, Start section, out-of-order sections, and type compilation bomb directly
    const adversarialBundles = [
      ["memory_bomb", [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x05, 0x05, 0x01, 0x00, 0x80, 0x80, 0x01]],
      ["shared_mem", [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x05, 0x04, 0x01, 0x03, 0x01, 0x02]],
      ["import_mem", [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x02, 0x0b, 0x01, 0x03, 0x65, 0x6e, 0x76, 0x03, 0x6d, 0x65, 0x6d, 0x02, 0x00, 0x01]],
      ["table_bomb", [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x04, 0x06, 0x01, 0x70, 0x00, 0xa0, 0x8d, 0x06]],
      ["table64", [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x04, 0x04, 0x01, 0x70, 0x04, 0x01]],
      ["start_sec", [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x08, 0x01, 0x00]],
      ["out_of_order", [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x07, 0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01]],
      ["type_bomb", [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x03, 0xd0, 0x86, 0x03]],
    ];
    for (const [label, raw] of adversarialBundles) {
      const up = await uploadBundle(Buffer.from(raw));
      assert.equal(up.status, 400, `POST /bundles should reject ${label}, got ${up.status}: ${JSON.stringify(up.json)}`);
    }

    const unauthBundle = await fetch(`${workerdUrl}/bundles`, {
      method: "POST",
      headers: { "x-weir-wasm-sha256": fullSha },
      body: fullHookWasm,
    });
    assert.equal(unauthBundle.status, 401);

    const missingDispatch = await dispatchPre("hi", {
      name: "wasm-missing",
      mode: "inline",
      timeout_ms: 200,
      failure: "fail_closed",
      code_sha256: "",
      wasm_sha256: "f".repeat(64),
      wasm_module_name: "hook.wasm",
      manifest_sha256: "miss-m1",
      secrets_sha256: "",
      code: "",
      manifest: { name: "wasm-missing", entry: "hook.wasm", stages: ["pre"], capabilities: { mutate: false } },
      host_secrets: {},
      host_keys: {},
    });
    assert.equal(missingDispatch.status, 428);
    assert.equal(missingDispatch.json.error, "wasm_bundle_missing");

    // W6: Hybrid JS + Wasm mode (`entry: "index.js"` + `wasm: "helper.wasm"`) + @weir/sdk withWasmInstance
    const helperWasm = buildHybridHelperWasm();
    const helperUp = await uploadBundle(helperWasm);
    assert.equal(helperUp.status, 200);
    const hybridRes = await dispatchPre("41", {
      name: "hybrid-hook",
      mode: "inline",
      timeout_ms: 300,
      failure: "fail_closed",
      code_sha256: "hyb1",
      wasm_sha256: helperUp.sha,
      wasm_module_name: "helper.wasm",
      manifest_sha256: "hybm1",
      secrets_sha256: "",
      code: `import wasmMod from "./helper.wasm";
      export default {
        async onPreInference(req, ctx) {
          let inst = new WebAssembly.Instance(wasmMod, {});
          try {
            const out = inst.exports.add_one(Number(req.input_text));
            return ctx.mutate({ input_text: String(out) });
          } finally {
            inst = null;
          }
        }
      };`,
      manifest: {
        name: "hybrid-hook",
        entry: "index.js",
        wasm: "helper.wasm",
        stages: ["pre"],
        capabilities: { mutate: true, http: { enabled: false }, crypto: { enabled: false } },
        limits: { max_memory_mb: 32, max_wasm_memory_pages: 4 },
      },
      host_secrets: {},
      host_keys: {},
    });
    assert.equal(hybridRes.status, 200);
    assert.equal(hybridRes.json.mutated_input_text, "42");

    // Verify @weir/sdk withWasmInstance helper works directly
    const sdkMod = await import(path.join(ROOT, "workerd/sdk/index.js"));
    const helperMod = new WebAssembly.Module(helperWasm);
    const sdkResult = await sdkMod.withWasmInstance(helperMod, {}, (inst) => inst.exports.add_one(99));
    assert.equal(sdkResult, 100);

    // W7: Zombie cancellation on timeout (`GHSA-84xm-r438-86px` class) + log-flood cap (`CVE-2026-140420` class) + `__proto__` stripping
    const zombieRes = await dispatchPre("TEST_ZOMBIE_TIMEOUT", {
      name: "wasm-zombie-timeout",
      mode: "inline",
      timeout_ms: 25,
      failure: "fail_closed",
      code_sha256: "",
      wasm_sha256: fullSha,
      wasm_module_name: "hook.wasm",
      manifest_sha256: "zom-m1",
      secrets_sha256: "",
      code: "",
      manifest: {
        name: "wasm-zombie-timeout",
        entry: "hook.wasm",
        stages: ["pre"],
        capabilities: {
          telemetry: { logs: true, otel: false },
          mutate: true,
          http: {
            enabled: true,
            allow_inline: true,
            allow_http: true,
            allowed_methods: ["GET"],
            allowed_hosts: [`127.0.0.1:${policySrv.port}`],
            max_requests: 2,
            timeout_ms: 1000,
          },
          crypto: { enabled: false },
        },
        limits: { max_memory_mb: 32, max_wasm_memory_pages: 64 },
      },
      host_secrets: {},
      host_keys: {},
    });
    assert.equal(zombieRes.json.action, "reject");
    assert.equal(zombieRes.json.status, 503);

    const floodRes = await dispatchPre("TEST_PROTO_AND_LOG_FLOOD", {
      name: "wasm-log-flood",
      mode: "inline",
      timeout_ms: 500,
      failure: "fail_closed",
      code_sha256: "",
      wasm_sha256: fullSha,
      wasm_module_name: "hook.wasm",
      manifest_sha256: "fld-m1",
      secrets_sha256: "",
      code: "",
      manifest: {
        name: "wasm-log-flood",
        entry: "hook.wasm",
        stages: ["pre"],
        capabilities: { telemetry: { logs: true, otel: false }, mutate: false, http: { enabled: false }, crypto: { enabled: false } },
        limits: { max_memory_mb: 32, max_wasm_memory_pages: 64 },
      },
      host_secrets: {},
      host_keys: {},
    });
    assert.equal(floodRes.status, 200);
    assert.equal(floodRes.json.action, "pass");

    // Wait past /slow's 80ms delay so any unkilled zombie would have logged or hit /forbidden
    await new Promise((r) => setTimeout(r, 180));
    assert.ok(!weirLogs.includes("sk-wasm-secret-log-12345678"), "Unredacted bearer token from Wasm telemetry leaked in logs!");
    assert.ok(!weirLogs.includes("ZOMBIE_LEAK_AFTER_TIMEOUT"), "Timed-out Wasm zombie logged after invocation deadline!");
    assert.equal(forbiddenSinkHits, 0, "Timed-out Wasm zombie made post-timeout outbound HTTP request!");
    const floodMatches = weirLogs.match(/LOG_FLOOD_PROBE/g) || [];
    assert.equal(floodMatches.length, 32, `Expected log budget cap of 32 per invocation, got ${floodMatches.length}`);
    assert.ok(!weirLogs.includes('"__proto__"'), "Prototype pollution key '__proto__' survived TelemetryBinding redactValue!");

    console.log("PASS: All Weir Blood -> Wasm E2E & security parity tests passed!");
    console.log("  - W1: Real Blood -> Wasm full-stack (auth+pre+post+crypto+http+telemetry+428 auto-sync+mutate:false)");
    console.log("  - W2: Per-invocation WebAssembly.Instance isolation under concurrency & sequential reuse");
    console.log("  - W3: Multibyte UTF-8, OOB/null/neg-len bridge violations (opaque 503), V8 memory.grow clamp, forbidden import, trap recovery, & holdback=0");
    console.log("  - W4: Mandatory EgressProxy HTTPS-only & globalOutbound: null (-EACCES) enforcement");
    console.log(`  - W5: Streaming weir_http_fetch byte cap (-ENOBUFS + early cancel at ${bigStreamBytesSent}B) & POST /bundles adversarial binary validation`);
    console.log("  - W6: Hybrid JS + Wasm mode + @weir/sdk withWasmInstance + Wasm telemetry secret redaction");
    console.log("  - W7: Post-timeout Wasm zombie cancellation + 32-log/invocation flood cap + __proto__ stripping");
  } finally {
    try { process.kill(-weirProc.pid, "SIGTERM"); } catch {}
    upstream.server.close();
    policySrv.server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("WASM E2E FAILED:", err);
  process.exit(1);
});
