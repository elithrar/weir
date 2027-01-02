import { WorkerEntrypoint } from "cloudflare:workers";

const textEncoder = new TextEncoder();

// Sensitive key-name & token-pattern redaction for logs, telemetry, and error messages.
const SAFE_LOG_KEYS = new Set([
  "input_tokens",
  "output_tokens",
  "total_tokens",
  "prompt_tokens",
  "completion_tokens",
  "key_fingerprint",
  "auth_source",
  "audit_id",
  "token_count",
]);

const SENSITIVE_KEY_RE =
  /(^|[_-])(authorization|proxy-authorization|cookie|set-cookie|secret|token|password|passwd|api[_-]?key|private[_-]?key|credential|host_secrets|host_keys|ipc_token|upstream_auth_value)($|[_-])/i;

function redactString(input) {
  let s = String(input ?? "");
  s = s.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [REDACTED]");
  s = s.replace(/\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{8,}\b/g, "[REDACTED_JWT]");
  s = s.replace(/\b(?:sk|pk|gk|weir)_[A-Za-z0-9_-]{8,}\b/g, "[REDACTED_KEY]");
  s = s.replace(/\bsk-[A-Za-z0-9_-]{8,}\b/g, "[REDACTED_KEY]");
  s = s.replace(/\bAIza[A-Za-z0-9_-]{16,}\b/g, "[REDACTED_KEY]");
  s = s.replace(/\bWEIR_(?:KEY|SECRET)_[A-Z0-9_]+\b/g, "[REDACTED_ENV]");
  return s;
}

const MAX_REDACT_STRING_CHARS = 4096;
const MAX_REDACT_ENTRIES = 64;
const FORBIDDEN_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function redactValue(val, depth = 0) {
  if (val === null || val === undefined) return val;
  if (typeof val === "string") {
    const clipped = val.length > MAX_REDACT_STRING_CHARS ? `${val.slice(0, MAX_REDACT_STRING_CHARS)}...[TRUNCATED]` : val;
    return redactString(clipped);
  }
  if (typeof val !== "object") return val;
  if (depth > 6) return "[TRUNCATED]";
  if (Array.isArray(val)) {
    return val.slice(0, MAX_REDACT_ENTRIES).map((item) => redactValue(item, depth + 1));
  }
  // Null-prototype map prevents untrusted JSON keys like "__proto__" from mutating prototypes.
  const out = Object.create(null);
  let count = 0;
  for (const [k, v] of Object.entries(val)) {
    if (count >= MAX_REDACT_ENTRIES) break;
    if (FORBIDDEN_PROTO_KEYS.has(k)) continue;
    count += 1;
    const lk = k.toLowerCase();
    if (!SAFE_LOG_KEYS.has(lk) && SENSITIVE_KEY_RE.test(lk)) {
      out[k] = "[REDACTED]";
    } else {
      out[k] = redactValue(v, depth + 1);
    }
  }
  return out;
}

// Strict per-invocation budget tracking keyed by a unique invocationId (UUID).
// Prevents concurrent invocations or timed-out zombie tasks from sharing, stealing, or flooding host bindings.
const invocationBudgets = new Map();
const DEFAULT_MAX_LOGS_PER_INVOCATION = 32;
const DEFAULT_MAX_ATTRS_PER_INVOCATION = 32;
const DEFAULT_MAX_CRYPTO_OPS_PER_INVOCATION = 32;

function normalizeBudgetLimit(raw, fallback) {
  if (raw === undefined || raw === null) return fallback;
  const n = Math.floor(Number(raw));
  return Number.isFinite(n) && n >= 0 ? n : 0;
}

function beginInvocationBudget(invocationId, maxEgress, maxMetrics) {
  invocationBudgets.set(invocationId, {
    egressRemaining: maxEgress,
    metricsRemaining: maxMetrics,
    logsRemaining: DEFAULT_MAX_LOGS_PER_INVOCATION,
    attrsRemaining: DEFAULT_MAX_ATTRS_PER_INVOCATION,
    cryptoRemaining: DEFAULT_MAX_CRYPTO_OPS_PER_INVOCATION,
  });
}

function endInvocationBudget(invocationId) {
  invocationBudgets.delete(invocationId);
}

function consumeEgressBudget(invocationId) {
  const entry = invocationBudgets.get(invocationId);
  if (!entry || entry.egressRemaining <= 0) return false;
  entry.egressRemaining -= 1;
  return true;
}

function consumeMetricBudget(invocationId) {
  const entry = invocationBudgets.get(invocationId);
  if (!entry || entry.metricsRemaining <= 0) return false;
  entry.metricsRemaining -= 1;
  return true;
}

function consumeLogBudget(invocationId) {
  const entry = invocationBudgets.get(invocationId);
  if (!entry || entry.logsRemaining <= 0) return false;
  entry.logsRemaining -= 1;
  return true;
}

function consumeAttrBudget(invocationId) {
  const entry = invocationBudgets.get(invocationId);
  if (!entry || entry.attrsRemaining <= 0) return false;
  entry.attrsRemaining -= 1;
  return true;
}

function consumeCryptoBudget(invocationId) {
  const entry = invocationBudgets.get(invocationId);
  if (!entry || entry.cryptoRemaining <= 0) return false;
  entry.cryptoRemaining -= 1;
  return true;
}

function parseHostPattern(raw) {
  const s = String(raw || "").trim().toLowerCase();
  if (!s) return null;
  if (s.startsWith("[")) {
    const closeIdx = s.indexOf("]");
    if (closeIdx === -1) return null;
    const host = s.slice(0, closeIdx + 1);
    const rest = s.slice(closeIdx + 1);
    if (rest.startsWith(":") && rest.length > 1) {
      return { host, port: rest.slice(1) };
    }
    return { host, port: null };
  }
  const colonIdx = s.indexOf(":");
  if (colonIdx !== -1 && s.indexOf(":", colonIdx + 1) === -1) {
    return { host: s.slice(0, colonIdx), port: s.slice(colonIdx + 1) || null };
  }
  return { host: s, port: null };
}

function hostMatchesPattern(patternStr, hostname, effectivePort, defaultPort) {
  const parsed = parseHostPattern(patternStr);
  if (!parsed) return false;
  if (parsed.host !== hostname) return false;
  if (parsed.port !== null) {
    return effectivePort === parsed.port;
  }
  // Bare hostnames match ONLY the scheme's default port (443 for https, 80 for http).
  return effectivePort === defaultPort;
}

function findCredentialRef(credsMap, hostname, effectivePort, defaultPort) {
  if (!credsMap || typeof credsMap !== "object") return null;
  for (const [pattern, ref] of Object.entries(credsMap)) {
    if (hostMatchesPattern(pattern, hostname, effectivePort, defaultPort)) {
      return ref;
    }
  }
  return null;
}

async function timingSafeStringEqual(a, b) {
  const ba = textEncoder.encode(String(a ?? ""));
  const bb = textEncoder.encode(String(b ?? ""));
  const ha = await crypto.subtle.digest("SHA-256", ba);
  const hb = await crypto.subtle.digest("SHA-256", bb);
  const eqHash = crypto.subtle.timingSafeEqual(new Uint8Array(ha), new Uint8Array(hb));
  return eqHash && ba.byteLength === bb.byteLength;
}

function extractBearer(headerVal) {
  const trimmed = String(headerVal || "").trim();
  if (trimmed.length < 7) return "";
  if (trimmed.slice(0, 7).toLowerCase() !== "bearer ") return "";
  return trimmed.slice(7).trim();
}

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Bounded SHA-256-verified cache of raw `.wasm` module binaries populated via `POST /bundles`.
// Enforces BOTH entry count (64) and total byte cap (64 MiB) so cached bundles cannot OOM the dispatcher.
// Always hands out fresh `.slice()` / clamped copies so buffer transfer can never detach cached entries.
const MAX_WASM_BUNDLE_BYTES = 8 * 1024 * 1024;
const MAX_WASM_BUNDLE_ENTRIES = 64;
const MAX_WASM_BUNDLE_TOTAL_BYTES = 64 * 1024 * 1024;
const HARD_MAX_WASM_PAGES = 512;
const MAX_WASM_TYPES = 10_000;
const MAX_WASM_IMPORTS = 256;
const MAX_WASM_FUNCTIONS = 20_000;
const MAX_WASM_TABLES = 8;
const MAX_WASM_TABLE_INIT_ELEMS = 16_384;
const MAX_WASM_TABLE_MAX_ELEMS = 65_536;
const MAX_WASM_GLOBALS = 4_096;
const MAX_WASM_EXPORTS = 4_096;
const MAX_WASM_SEGMENTS = 10_000;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const SAFE_HYBRID_WASM_RE = /^[A-Za-z0-9._/-]+\.wasm$/;
const RESERVED_WORKER_MODULES = new Set(["__lockdown.js", "__bootstrap.js", "interceptor.js"]);
const PURE_WASM_ALLOWED_IMPORTS = new Set([
  "weir_input_len",
  "weir_get_input",
  "weir_set_result",
  "weir_telemetry_log",
  "weir_telemetry_metric",
  "weir_telemetry_set_attr",
  "weir_crypto_hmac",
  "weir_crypto_verify",
  "weir_crypto_tokenize",
  "weir_http_fetch",
]);
const wasmTextDecoder = new TextDecoder("utf-8", { fatal: true });
const wasmBundles = new Map();
let wasmBundleTotalBytes = 0;

function readLebU32(bytes, state) {
  let result = 0;
  let shift = 0;
  for (let i = 0; i < 5; i += 1) {
    if (state.pos >= bytes.byteLength) return -1;
    const b = bytes[state.pos++];
    if (i === 4 && (b & 0xf0) !== 0) return -1;
    result = (result | ((b & 0x7f) << shift)) >>> 0;
    if ((b & 0x80) === 0) return result;
    shift += 7;
  }
  return -1;
}

function encodeUleb32(value) {
  let n = value >>> 0;
  const out = [];
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

function readWasmName(bytes, state) {
  const n = readLebU32(bytes, state);
  if (n < 0 || n > bytes.byteLength - state.pos) return null;
  const slice = bytes.subarray(state.pos, state.pos + n);
  state.pos += n;
  try {
    return wasmTextDecoder.decode(slice);
  } catch {
    return null;
  }
}

function validateTableLimits(sec, st) {
  if (st.pos >= sec.byteLength) return { ok: false, error: "invalid_wasm_table" };
  const flags = sec[st.pos++];
  if ((flags & 0x04) !== 0) return { ok: false, error: "wasm_table64_forbidden" };
  if (flags !== 0x00 && flags !== 0x01) return { ok: false, error: "invalid_wasm_table" };
  const init = readLebU32(sec, st);
  if (init < 0 || init > MAX_WASM_TABLE_INIT_ELEMS) return { ok: false, error: "wasm_table_limit_exceeded" };
  if (flags === 0x01) {
    const maxElems = readLebU32(sec, st);
    if (maxElems < init || maxElems > MAX_WASM_TABLE_MAX_ELEMS) {
      return { ok: false, error: "wasm_table_limit_exceeded" };
    }
  }
  return { ok: true };
}

function sectionOrderRank(sectionId) {
  if (sectionId === 12) return 10; // DataCount precedes Code
  if (sectionId === 10) return 11; // Code
  if (sectionId === 11) return 12; // Data
  if (sectionId === 13) return 6;  // Tag sits after Memory (5) / before Global (6)
  if (sectionId >= 6 && sectionId <= 9) return sectionId + 1;
  return sectionId;
}

/**
 * Defense-in-depth Wasm binary, Table, Start, Compilation-Bomb, and Memory-section validator
 * inside `workerd` (`POST /bundles`): mirrors `src/wasm.blood` and records Section 5 byte
 * offsets so `clampWasmMemoryMax` can enforce an engine-level V8 `WebAssembly.Memory` ceiling.
 */
function validateWasmBinaryBytes(bytes) {
  if (bytes.byteLength < 8 || bytes.byteLength > MAX_WASM_BUNDLE_BYTES) {
    return { ok: false, error: "invalid_wasm_size" };
  }
  if (
    bytes[0] !== 0x00 ||
    bytes[1] !== 0x61 ||
    bytes[2] !== 0x73 ||
    bytes[3] !== 0x6d ||
    bytes[4] !== 0x01 ||
    bytes[5] !== 0x00 ||
    bytes[6] !== 0x00 ||
    bytes[7] !== 0x00
  ) {
    return { ok: false, error: "invalid_wasm_magic" };
  }

  let initialPages = 0;
  let maxPages = null;
  let memSection = null;
  let pureImportsValid = true;
  let seenMask = 0;
  let lastOrderRank = 0;
  let declaredFuncCount = null;
  const top = { pos: 8 };

  while (top.pos < bytes.byteLength) {
    const sectionStart = top.pos;
    const sectionId = bytes[top.pos++];
    if (sectionId > 13) return { ok: false, error: "invalid_wasm_section" };
    if (sectionId !== 0) {
      const bit = 1 << sectionId;
      if ((seenMask & bit) !== 0) return { ok: false, error: "duplicate_wasm_section" };
      seenMask |= bit;
      const rank = sectionOrderRank(sectionId);
      if (rank <= lastOrderRank) return { ok: false, error: "out_of_order_wasm_section" };
      lastOrderRank = rank;
    }
    const sectionLen = readLebU32(bytes, top);
    if (sectionLen < 0 || sectionLen > bytes.byteLength - top.pos) {
      return { ok: false, error: "truncated_wasm_section" };
    }
    const sectionEnd = top.pos + sectionLen;
    const sec = bytes.subarray(top.pos, sectionEnd);
    top.pos = sectionEnd;

    if (sectionId === 1) {
      const st = { pos: 0 };
      const count = readLebU32(sec, st);
      if (count < 0 || count > MAX_WASM_TYPES) return { ok: false, error: "wasm_type_limit_exceeded" };
    } else if (sectionId === 2) {
      // Import section: forbid imported memories (kind 0x02) and enforce table/import caps.
      const st = { pos: 0 };
      const count = readLebU32(sec, st);
      if (count < 0 || count > MAX_WASM_IMPORTS) return { ok: false, error: "invalid_wasm_imports" };
      for (let i = 0; i < count; i += 1) {
        const modName = readWasmName(sec, st);
        const fieldName = readWasmName(sec, st);
        if (modName === null || fieldName === null || st.pos >= sec.byteLength) {
          return { ok: false, error: "invalid_wasm_imports" };
        }
        const kind = sec[st.pos++];
        if (kind === 0x00) {
          if (readLebU32(sec, st) < 0) return { ok: false, error: "invalid_wasm_imports" };
          if (modName !== "env" || !PURE_WASM_ALLOWED_IMPORTS.has(fieldName)) {
            pureImportsValid = false;
          }
        } else if (kind === 0x01) {
          pureImportsValid = false;
          if (st.pos >= sec.byteLength) return { ok: false, error: "invalid_wasm_imports" };
          st.pos += 1; // elemtype
          const tblCheck = validateTableLimits(sec, st);
          if (!tblCheck.ok) return tblCheck;
        } else if (kind === 0x02) {
          return { ok: false, error: "wasm_imported_memory_forbidden" };
        } else if (kind === 0x03) {
          pureImportsValid = false;
          if (st.pos + 2 > sec.byteLength) return { ok: false, error: "invalid_wasm_imports" };
          st.pos += 2;
        } else if (kind === 0x04) {
          pureImportsValid = false;
          if (st.pos >= sec.byteLength) return { ok: false, error: "invalid_wasm_imports" };
          st.pos += 1;
          if (readLebU32(sec, st) < 0) return { ok: false, error: "invalid_wasm_imports" };
        } else {
          return { ok: false, error: "invalid_wasm_imports" };
        }
      }
      if (st.pos !== sec.byteLength) return { ok: false, error: "invalid_wasm_imports" };
    } else if (sectionId === 3) {
      const st = { pos: 0 };
      const count = readLebU32(sec, st);
      if (count < 0 || count > MAX_WASM_FUNCTIONS) return { ok: false, error: "wasm_function_limit_exceeded" };
      declaredFuncCount = count;
    } else if (sectionId === 4) {
      // Table section: prevent table-allocation OOM bombs and table64 bugs.
      const st = { pos: 0 };
      const count = readLebU32(sec, st);
      if (count < 0 || count > MAX_WASM_TABLES) return { ok: false, error: "wasm_table_limit_exceeded" };
      for (let i = 0; i < count; i += 1) {
        if (st.pos >= sec.byteLength) return { ok: false, error: "invalid_wasm_table" };
        const first = sec[st.pos++];
        if (first === 0x40) return { ok: false, error: "wasm_table_init_expr_forbidden" };
        const tblCheck = validateTableLimits(sec, st);
        if (!tblCheck.ok) return tblCheck;
      }
      if (st.pos !== sec.byteLength) return { ok: false, error: "invalid_wasm_table" };
    } else if (sectionId === 5) {
      // Memory section: single unshared 32-bit memory within HARD_MAX_WASM_PAGES.
      const st = { pos: 0 };
      const count = readLebU32(sec, st);
      if (count < 0) return { ok: false, error: "invalid_wasm_memory" };
      if (count > 1) return { ok: false, error: "wasm_multi_memory_forbidden" };
      if (count === 1) {
        if (st.pos >= sec.byteLength) return { ok: false, error: "invalid_wasm_memory" };
        const flags = sec[st.pos++];
        if ((flags & 0x02) !== 0) return { ok: false, error: "wasm_shared_memory_forbidden" };
        if ((flags & 0x04) !== 0) return { ok: false, error: "wasm_memory64_forbidden" };
        if (flags !== 0x00 && flags !== 0x01) return { ok: false, error: "invalid_wasm_memory" };
        const init = readLebU32(sec, st);
        if (init < 0 || init > HARD_MAX_WASM_PAGES) {
          return { ok: false, error: "wasm_memory_limit_exceeded" };
        }
        initialPages = init;
        if (flags === 0x01) {
          const declaredMax = readLebU32(sec, st);
          if (declaredMax < init || declaredMax > HARD_MAX_WASM_PAGES) {
            return { ok: false, error: "wasm_memory_limit_exceeded" };
          }
          maxPages = declaredMax;
        }
        memSection = { start: sectionStart, end: sectionEnd, initialPages: init, maxPages };
      }
      if (st.pos !== sec.byteLength) return { ok: false, error: "invalid_wasm_memory" };
    } else if (sectionId === 6) {
      const st = { pos: 0 };
      const count = readLebU32(sec, st);
      if (count < 0 || count > MAX_WASM_GLOBALS) return { ok: false, error: "wasm_global_limit_exceeded" };
    } else if (sectionId === 7) {
      const st = { pos: 0 };
      const count = readLebU32(sec, st);
      if (count < 0 || count > MAX_WASM_EXPORTS) return { ok: false, error: "wasm_export_limit_exceeded" };
    } else if (sectionId === 8) {
      return { ok: false, error: "wasm_start_section_forbidden" };
    } else if (sectionId === 9 || sectionId === 11) {
      const st = { pos: 0 };
      const count = readLebU32(sec, st);
      if (count < 0 || count > MAX_WASM_SEGMENTS) return { ok: false, error: "wasm_segment_limit_exceeded" };
    } else if (sectionId === 10) {
      const st = { pos: 0 };
      const count = readLebU32(sec, st);
      if (count < 0 || count > MAX_WASM_FUNCTIONS) return { ok: false, error: "wasm_function_limit_exceeded" };
      if (declaredFuncCount !== null && declaredFuncCount !== count) {
        return { ok: false, error: "wasm_code_count_mismatch" };
      }
    }
  }

  return { ok: true, initialPages, maxPages, memSection, pureImportsValid };
}

/**
 * Produces a fresh Wasm byte copy with Section 5's `max` pages clamped to `limitPages`
 * whenever the module omitted a declared maximum (`flags = 0x00`). Because Section 5 is
 * self-contained and no indices/offsets depend on its byte length, this enforces a native
 * V8 C++ `WebAssembly.Memory` ceiling BEFORE `memory.grow()` allocates a single page.
 */
function clampWasmMemoryMax(entry, limitPages) {
  const ms = entry.memSection;
  if (!ms || ms.maxPages !== null) {
    return entry.bytes.slice();
  }
  const body = [0x01, 0x01, ...encodeUleb32(ms.initialPages), ...encodeUleb32(limitPages)];
  const newSection = new Uint8Array([0x05, ...encodeUleb32(body.length), ...body]);
  const prefixLen = ms.start;
  const suffixLen = entry.bytes.byteLength - ms.end;
  const out = new Uint8Array(prefixLen + newSection.byteLength + suffixLen);
  out.set(entry.bytes.subarray(0, prefixLen), 0);
  out.set(newSection, prefixLen);
  out.set(entry.bytes.subarray(ms.end), prefixLen + newSection.byteLength);
  return out;
}

function getWasmBundleEntry(sha256) {
  const existing = wasmBundles.get(sha256);
  if (!existing) return null;
  // Refresh LRU recency on hit
  wasmBundles.delete(sha256);
  wasmBundles.set(sha256, existing);
  return existing;
}

function putWasmBundle(sha256, entry) {
  const prev = wasmBundles.get(sha256);
  if (prev) {
    wasmBundleTotalBytes -= prev.bytes.byteLength;
    wasmBundles.delete(sha256);
  }
  wasmBundles.set(sha256, entry);
  wasmBundleTotalBytes += entry.bytes.byteLength;
  while (
    wasmBundles.size > 1 &&
    (wasmBundles.size > MAX_WASM_BUNDLE_ENTRIES || wasmBundleTotalBytes > MAX_WASM_BUNDLE_TOTAL_BYTES)
  ) {
    const oldestKey = wasmBundles.keys().next().value;
    const oldestVal = wasmBundles.get(oldestKey);
    wasmBundles.delete(oldestKey);
    if (oldestVal) {
      wasmBundleTotalBytes -= oldestVal.bytes.byteLength;
    }
  }
}

async function handleBundleUpload(request) {
  const declaredSha = String(request.headers.get("x-weir-wasm-sha256") || "").trim().toLowerCase();
  if (!SHA256_HEX_RE.test(declaredSha)) {
    return Response.json({ error: "invalid_wasm_sha256" }, { status: 400 });
  }

  // Stream request body with hard size cap so oversized payloads fail closed without OOM.
  const chunks = [];
  let totalBytes = 0;
  if (request.body) {
    const reader = request.body.getReader();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          totalBytes += value.byteLength;
          if (totalBytes > MAX_WASM_BUNDLE_BYTES) {
            await reader.cancel();
            return Response.json({ error: "wasm_too_large" }, { status: 413 });
          }
          chunks.push(value);
        }
      }
    } finally {
      try { reader.releaseLock(); } catch (_) {}
    }
  }

  if (totalBytes < 8) {
    return Response.json({ error: "wasm_too_small" }, { status: 400 });
  }
  const rawBytes = new Uint8Array(totalBytes);
  let offset = 0;
  for (const c of chunks) {
    rawBytes.set(c, offset);
    offset += c.byteLength;
  }

  // Defense-in-depth: validate \0asm header, sections, table/memory limits, and no Start section.
  const check = validateWasmBinaryBytes(rawBytes);
  if (!check.ok) {
    return Response.json({ error: check.error }, { status: 400 });
  }

  const actualSha = await sha256Hex(rawBytes);
  if (actualSha !== declaredSha) {
    return Response.json({ error: "wasm_sha256_mismatch" }, { status: 400 });
  }

  putWasmBundle(actualSha, {
    bytes: rawBytes,
    initialPages: check.initialPages,
    maxPages: check.maxPages,
    memSection: check.memSection,
    pureImportsValid: check.pureImportsValid,
  });
  return Response.json({ ok: true, wasm_sha256: actualSha, bytes: rawBytes.byteLength });
}

/**
 * Atomically snapshots all `.wasm` bundles required by a dispatch request BEFORE any async
 * step or `ctx.waitUntil` tap runs, eliminating mid-request LRU eviction races.
 */
function snapshotStepBundlesOrResponse(inlineSteps, tapSteps) {
  const bundles = new Map();
  const missing = [];
  const seenMissing = new Set();
  for (const step of [...inlineSteps, ...tapSteps]) {
    const sha = typeof step?.wasm_sha256 === "string" ? step.wasm_sha256.trim().toLowerCase() : "";
    if (!sha || bundles.has(sha) || seenMissing.has(sha)) continue;
    if (!SHA256_HEX_RE.test(sha)) {
      return { error: Response.json({ error: "invalid_wasm_sha256" }, { status: 400 }), bundles };
    }
    const entry = getWasmBundleEntry(sha);
    if (!entry) {
      seenMissing.add(sha);
      missing.push(sha);
    } else {
      bundles.set(sha, entry);
    }
  }
  if (missing.length > 0) {
    return { error: Response.json({ error: "wasm_bundle_missing", missing }, { status: 428 }), bundles };
  }
  return { error: null, bundles };
}

/**
 * Capability-enforced outbound HTTP proxy attached via `globalOutbound` to Dynamic Workers
 * whose JSONC manifest grants `capabilities.http.enabled = true`.
 */
export class EgressProxy extends WorkerEntrypoint {
  async fetch(request) {
    const { interceptorId, policy, mode, secrets, invocationId } = this.ctx.props;
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    const hostname = url.hostname.toLowerCase();
    const defaultPort = url.protocol === "https:" ? "443" : url.protocol === "http:" ? "80" : "";
    const effectivePort = url.port || defaultPort;
    const hostPort = url.port ? `${hostname}:${url.port}` : hostname;

    if (url.protocol !== "https:" && url.protocol !== "http:") {
      console.warn(JSON.stringify({
        event: "weir.egress.denied",
        interceptor: interceptorId,
        host: hostPort,
        method,
        reason: "protocol_not_allowed",
      }));
      return new Response(
        JSON.stringify({ error: "egress_denied", reason: "protocol is not allowed" }),
        { status: 403, headers: { "content-type": "application/json" } },
      );
    }

    if (url.protocol === "http:" && !policy.allow_http) {
      console.warn(JSON.stringify({
        event: "weir.egress.denied",
        interceptor: interceptorId,
        host: hostPort,
        method,
        reason: "https_required",
      }));
      return new Response(
        JSON.stringify({ error: "egress_denied", reason: "plaintext http requires capabilities.http.allow_http=true" }),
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

    const allowedHosts = policy.allowed_hosts || [];
    const hostOk = allowedHosts.some((entry) =>
      hostMatchesPattern(entry, hostname, effectivePort, defaultPort),
    );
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

    const maxReqs = normalizeBudgetLimit(policy.max_requests, 2);
    if (!consumeEgressBudget(invocationId)) {
      return new Response(
        JSON.stringify({ error: "egress_denied", reason: `max_requests (${maxReqs}) exceeded` }),
        { status: 429, headers: { "content-type": "application/json" } },
      );
    }

    const headers = new Headers(request.headers);
    // Strip isolate-supplied ambient session/proxy auth headers unconditionally.
    headers.delete("cookie");
    headers.delete("proxy-authorization");

    const credRef = findCredentialRef(policy.credentials, hostname, effectivePort, defaultPort);
    if (credRef) {
      if (url.protocol !== "https:") {
        console.warn(JSON.stringify({
          event: "weir.egress.denied",
          interceptor: interceptorId,
          host: hostPort,
          method,
          reason: "credentials_require_https",
        }));
        return new Response(
          JSON.stringify({ error: "egress_denied", reason: "host credentials cannot be injected over plaintext http" }),
          { status: 403, headers: { "content-type": "application/json" } },
        );
      }
      headers.delete("authorization");
      if (secrets && secrets[credRef]) {
        headers.set("authorization", `Bearer ${secrets[credRef]}`);
      }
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
        error: redactString(String(err)),
        duration_ms: Number((performance.now() - t0).toFixed(3)),
      }));
      return new Response(JSON.stringify({ error: "egress_failed" }), {
        status: 502,
        headers: { "content-type": "application/json" },
      });
    }
  }
}

/**
 * Capability-scoped telemetry binding (`env.TELEMETRY`) so network-blind interceptors
 * can still emit structured logs and bounded custom OTel attributes/metrics.
 * Enforces per-invocation budgets across log, metric, and setAttr so timed-out zombie
 * tasks or tight hostcall loops cannot flood dispatcher memory/stdout.
 */
export class TelemetryBinding extends WorkerEntrypoint {
  async log(level, message, fields = {}) {
    const { interceptorId, version, policy, invocationId } = this.ctx.props;
    if (policy && policy.logs === false) return;
    if (!consumeLogBudget(invocationId)) return;
    const rawMsg = String(message ?? "");
    const clippedMsg = rawMsg.length > MAX_REDACT_STRING_CHARS ? `${rawMsg.slice(0, MAX_REDACT_STRING_CHARS)}...[TRUNCATED]` : rawMsg;
    console.log(JSON.stringify({
      event: "weir.interceptor.log",
      level: String(level || "info").slice(0, 16),
      interceptor: interceptorId,
      version,
      message: redactString(clippedMsg),
      fields: redactValue(fields),
    }));
  }

  async metric(name, value, labels = {}) {
    const { interceptorId, version, policy, invocationId } = this.ctx.props;
    if (!policy || !policy.otel) return;
    if (!consumeMetricBudget(invocationId)) return;
    console.log(JSON.stringify({
      event: "weir.interceptor.custom_metric",
      name: `weir.interceptor.custom.${String(name).slice(0, 128)}`,
      value: Number(value),
      labels: redactValue(labels),
      interceptor: interceptorId,
      version,
    }));
  }

  async setAttr(key, value) {
    const { interceptorId, version, policy, invocationId } = this.ctx.props;
    if (!policy || !policy.otel) return;
    if (!consumeAttrBudget(invocationId)) return;
    const safeKey = String(key).slice(0, 128);
    const lk = safeKey.toLowerCase();
    const safeVal = !SAFE_LOG_KEYS.has(lk) && SENSITIVE_KEY_RE.test(lk)
      ? "[REDACTED]"
      : redactValue(value);
    console.log(JSON.stringify({
      event: "weir.interceptor.span_attr",
      interceptor: interceptorId,
      version,
      key: safeKey,
      value: safeVal,
    }));
  }
}

// Bounded CryptoKey cache keyed by `${keyRef}:${sha256(rawKey)}` so per-invocation CryptoBinding
// RPC stubs pay zero importKey overhead and automatically invalidate on key rotation.
const MAX_CRYPTO_KEY_CACHE_ENTRIES = 64;
const MAX_CRYPTO_INPUT_BYTES = 64 * 1024;
const cryptoKeyCache = new Map();

/**
 * Host-managed keyed crypto binding (`env.CRYPTO`) so secret key material never enters
 * a Dynamic Worker isolate. Uses domain separation between `hmacSha256` and `tokenize`,
 * caches imported CryptoKey handles, enforces >= 32-byte key material, enforces per-invocation
 * call budgets + post-timeout zombie termination, and provides constant-time `verifyHmac`.
 */
export class CryptoBinding extends WorkerEntrypoint {
  async #getCryptoKey(keyRef) {
    const { policy, hostKeys, invocationId } = this.ctx.props;
    if (!consumeCryptoBudget(invocationId)) {
      throw new Error("crypto capability denied");
    }
    const allowedKeys = policy?.keys || [];
    if (!allowedKeys.includes(keyRef)) {
      throw new Error("crypto capability denied");
    }
    const secretMaterial = hostKeys?.[keyRef];
    if (!secretMaterial) {
      throw new Error("crypto key is not provisioned on host");
    }
    const rawKey = textEncoder.encode(secretMaterial);
    if (rawKey.byteLength < 32) {
      throw new Error("crypto key does not meet minimum length");
    }
    const cacheKey = `${keyRef}:${await sha256Hex(rawKey)}`;
    const cached = cryptoKeyCache.get(cacheKey);
    if (cached) {
      cryptoKeyCache.delete(cacheKey);
      cryptoKeyCache.set(cacheKey, cached);
      return cached;
    }
    const cryptoKey = await crypto.subtle.importKey(
      "raw",
      rawKey,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign", "verify"],
    );
    cryptoKeyCache.set(cacheKey, cryptoKey);
    while (cryptoKeyCache.size > MAX_CRYPTO_KEY_CACHE_ENTRIES) {
      const oldest = cryptoKeyCache.keys().next().value;
      cryptoKeyCache.delete(oldest);
    }
    return cryptoKey;
  }

  async #signDomain(keyRef, domainPrefix, input) {
    const cryptoKey = await this.#getCryptoKey(keyRef);
    const payload = textEncoder.encode(`${domainPrefix}${String(input)}`);
    if (payload.byteLength > MAX_CRYPTO_INPUT_BYTES) {
      throw new Error("crypto input exceeds limit");
    }
    const sig = await crypto.subtle.sign("HMAC", cryptoKey, payload);
    return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  async hmacSha256(keyRef, input) {
    return await this.#signDomain(keyRef, "weir:hmac:v1:", input);
  }

  async verifyHmac(keyRef, input, expectedHex) {
    const cryptoKey = await this.#getCryptoKey(keyRef);
    const sigBytes = hexToBytes(expectedHex);
    if (!sigBytes || sigBytes.byteLength !== 32) {
      return false;
    }
    const payload = textEncoder.encode(`weir:hmac:v1:${String(input)}`);
    if (payload.byteLength > MAX_CRYPTO_INPUT_BYTES) {
      throw new Error("crypto input exceeds limit");
    }
    return await crypto.subtle.verify("HMAC", cryptoKey, sigBytes, payload);
  }

  async tokenize(keyRef, value) {
    const mac = await this.#signDomain(keyRef, "weir:tok:v1:", value);
    return `tok_${mac.slice(0, 32)}`;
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
          message: redactString(exc.message),
        }));
      }
    }
  }
}

/**
 * Separate ESM lockdown module imported FIRST in `__bootstrap.js` so `globalThis.crypto`
 * is masked BEFORE `./interceptor.js` top-level code evaluates (closing ESM import hoisting).
 */
function buildLockdownModule(manifest) {
  const allowKeylessCrypto = Boolean(
    manifest?.capabilities?.crypto?.enabled && manifest?.capabilities?.crypto?.webcrypto_keyless,
  );
  if (allowKeylessCrypto) {
    return "export {};\n";
  }
  return `
try {
  Object.defineProperty(globalThis, "crypto", {
    value: undefined,
    writable: false,
    configurable: false,
  });
} catch (_) {}
export {};
`;
}

/**
 * Generates the Dynamic Worker bootstrap module that imports `__lockdown.js` first
 * and wraps user hooks into a uniform Workers RPC `WorkerEntrypoint`.
 */
function buildBootstrapShim() {
  return `
import "./__lockdown.js";
import { WorkerEntrypoint } from "cloudflare:workers";
import userMod from "./interceptor.js";

function makeCtx(meta, env) {
  return {
    ...meta,
    pass: () => ({ action: "pass" }),
    mutate: (patch) => ({ action: "mutate", ...patch }),
    reject: (status, code, message) => ({ action: "reject", status, code, message }),
    abort: (status = 451, code = "policy_violation", message = "Aborted by post-inference interceptor") => ({
      aborted: true,
      abort_status: status,
      abort_code: code,
      abort_message: message,
      mutated: false,
      events: [],
    }),
    allow: (patch = {}) => ({ decision: "allow", ...patch }),
    abstain: () => ({ decision: "abstain" }),
    deny: (status = 403, reason = "forbidden") => ({ decision: "reject", status, reason }),
    telemetry: env.TELEMETRY,
    crypto: env.CRYPTO,
  };
}

export class WeirHookEntrypoint extends WorkerEntrypoint {
  #callEnv(telemetryBinding, cryptoBinding) {
    const out = { TELEMETRY: telemetryBinding || this.env.TELEMETRY };
    const cr = cryptoBinding || this.env.CRYPTO;
    if (cr !== undefined) out.CRYPTO = cr;
    return out;
  }

  async runAuth(payload, telemetryBinding, cryptoBinding, _timeoutMs) {
    const fn = typeof userMod?.onAuth === "function" ? userMod.onAuth : null;
    if (!fn) return { decision: "abstain" };
    const callEnv = this.#callEnv(telemetryBinding, cryptoBinding);
    return await fn(payload, makeCtx({ stage: "auth" }, callEnv), callEnv);
  }

  async runPre(payload, telemetryBinding, cryptoBinding, _timeoutMs) {
    const fn = typeof userMod?.onPreInference === "function" ? userMod.onPreInference : null;
    if (!fn) return { action: "pass" };
    const callEnv = this.#callEnv(telemetryBinding, cryptoBinding);
    return await fn(payload.request, makeCtx({ stage: "pre", principal: payload.principal }, callEnv), callEnv);
  }

  async runPost(payload, telemetryBinding, cryptoBinding, _timeoutMs) {
    const fn = typeof userMod?.onPostStream === "function" ? userMod.onPostStream : null;
    if (!fn) return { mutated: false, aborted: false, events: payload.events };
    const callEnv = this.#callEnv(telemetryBinding, cryptoBinding);
    const ctx = makeCtx({
      stage: "post",
      principal: payload.principal,
      upstream: payload.upstream,
      model: payload.model,
      holdbackBytes: payload.holdback_bytes || 0,
    }, callEnv);
    return await fn(payload.events, ctx, callEnv);
  }
}

export default {
  fetch() {
    return new Response("Weir Dynamic Worker uses Workers RPC", { status: 404 });
  },
};
`;
}

/**
 * Auto-generated Dynamic Worker bootstrap for pure `.wasm` interceptors (`entry: "*.wasm"`).
 * Runs strictly inside the isolated Dynamic Worker sandbox with:
 * - A fresh `WebAssembly.Instance` created and dropped on EVERY invocation (no shared memory/stack).
 * - Pull-input / push-result + caller-allocated host buffers (zero JS `blood_alloc` / Wasm re-entrancy).
 * - Paranoid Wasm <-> JS memory bounds validation on every crossing (`memory.grow`-safe).
 * - Streaming `resp.body.getReader()` byte cap with `reader.cancel()` + `-ENOBUFS` on `weir_http_fetch`.
 * - Strict capability allowlist routing HTTP through `globalThis.fetch` (`EgressProxy`).
 */
function buildWasmBootstrapShim(manifest) {
  const httpEnabled = Boolean(manifest?.capabilities?.http?.enabled);
  const cryptoEnabled = Boolean(manifest?.capabilities?.crypto?.enabled);
  const rawMaxPages = Number(manifest?.limits?.max_wasm_memory_pages ?? 256);
  const clampedPages = Number.isFinite(rawMaxPages) && rawMaxPages >= 1
    ? Math.min(512, Math.floor(rawMaxPages))
    : 256;
  const maxWasmMemBytes = clampedPages * 65536;

  return `
import "./__lockdown.js";
import { WorkerEntrypoint } from "cloudflare:workers";
import wasmMod from "./hook.wasm";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

const HTTP_ENABLED = ${httpEnabled ? "true" : "false"};
const CRYPTO_ENABLED = ${cryptoEnabled ? "true" : "false"};
const MAX_WASM_MEMORY_BYTES = ${maxWasmMemBytes};
const MAX_INPUT_BYTES = 12 * 1024 * 1024;
const MAX_DECISION_BYTES = 12 * 1024 * 1024;
const MAX_HOST_INPUT_BYTES = 256 * 1024;
const MAX_HTTP_RESP_BYTES = 256 * 1024;

const EPERM = -1;
const EACCES = -13;
const EINVAL = -22;
const ENOBUFS = -105;
const ECANCELED = -125;

function isPlainObject(val) {
  return Boolean(val) && typeof val === "object" && !Array.isArray(val);
}

function getMemoryView(memory) {
  if (!(memory instanceof WebAssembly.Memory)) return null;
  const buf = memory.buffer;
  if (buf.byteLength > MAX_WASM_MEMORY_BYTES) return null;
  return new Uint8Array(buf);
}

function readWasmBytes(memory, ptr, len, maxBytes) {
  const view = getMemoryView(memory);
  if (!view) return { ok: false, code: EPERM, fatal: true };
  const p = ptr >>> 0;
  const n = len >>> 0;
  // Validate pointer/range bounds BEFORE maxBytes so forged or negative i32 lengths fail closed.
  if (p === 0 && n > 0) return { ok: false, code: EINVAL, fatal: true };
  if (p + n > view.byteLength) return { ok: false, code: EINVAL, fatal: true };
  if (n > maxBytes) return { ok: false, code: ENOBUFS, fatal: false };
  return { ok: true, bytes: view.slice(p, p + n), fatal: false };
}

function writeWasmBytes(memory, ptr, cap, srcBytes) {
  const view = getMemoryView(memory);
  if (!view) return { code: EPERM, fatal: true };
  const p = ptr >>> 0;
  const c = cap >>> 0;
  const n = srcBytes.byteLength;
  if (p === 0 && c > 0) return { code: EINVAL, fatal: true };
  if (p + c > view.byteLength) return { code: EINVAL, fatal: true };
  if (n > c) return { code: ENOBUFS, fatal: false };
  view.set(srcBytes, p);
  return { code: n, fatal: false };
}

function parseJsonBytes(bytes) {
  try {
    return JSON.parse(textDecoder.decode(bytes));
  } catch {
    return null;
  }
}

async function runWasmStage(exportName, payloadObj, callEnv, defaultResult, timeoutMs) {
  const inBytes = textEncoder.encode(JSON.stringify(payloadObj));
  if (inBytes.byteLength > MAX_INPUT_BYTES) {
    throw new Error("wasm input exceeds limit");
  }
  const budgetMs = Number.isFinite(Number(timeoutMs)) && Number(timeoutMs) > 0 ? Number(timeoutMs) : 1500;
  const deadline = performance.now() + budgetMs;
  const remainingMs = () => deadline - performance.now();

  let memory = null;
  let resultBytes = null;
  let bridgeViolation = false;
  let inst = null;

  const checkDeadline = () => {
    if (remainingMs() <= 0) {
      bridgeViolation = true;
      return false;
    }
    return true;
  };

  const imports = {
    env: {
      weir_input_len() {
        if (!checkDeadline()) return ECANCELED;
        return inBytes.byteLength;
      },

      weir_get_input(outPtr, outCap) {
        if (!checkDeadline()) return ECANCELED;
        const wr = writeWasmBytes(memory, outPtr, outCap, inBytes);
        if (wr.fatal) bridgeViolation = true;
        return wr.code;
      },

      weir_set_result(inPtr, inLen) {
        if (!checkDeadline()) return ECANCELED;
        const rd = readWasmBytes(memory, inPtr, inLen, MAX_DECISION_BYTES);
        if (!rd.ok) {
          if (rd.fatal) bridgeViolation = true;
          return rd.code;
        }
        resultBytes = rd.bytes;
        return 0;
      },

      weir_telemetry_log: new WebAssembly.Suspending(async (inPtr, inLen) => {
        try {
          if (!checkDeadline()) return ECANCELED;
          const rd = readWasmBytes(memory, inPtr, inLen, MAX_HOST_INPUT_BYTES);
          if (!rd.ok) {
            if (rd.fatal) bridgeViolation = true;
            return rd.code;
          }
          const req = parseJsonBytes(rd.bytes);
          if (!isPlainObject(req)) return EINVAL;
          if (!callEnv.TELEMETRY) return EACCES;
          const fields = isPlainObject(req.fields) ? req.fields : {};
          await callEnv.TELEMETRY.log(String(req.level || "info"), String(req.message || ""), fields);
          return checkDeadline() ? 0 : ECANCELED;
        } catch {
          return EPERM;
        }
      }),

      weir_telemetry_metric: new WebAssembly.Suspending(async (inPtr, inLen) => {
        try {
          if (!checkDeadline()) return ECANCELED;
          const rd = readWasmBytes(memory, inPtr, inLen, MAX_HOST_INPUT_BYTES);
          if (!rd.ok) {
            if (rd.fatal) bridgeViolation = true;
            return rd.code;
          }
          const req = parseJsonBytes(rd.bytes);
          if (!isPlainObject(req)) return EINVAL;
          if (!callEnv.TELEMETRY) return EACCES;
          const labels = isPlainObject(req.labels) ? req.labels : {};
          await callEnv.TELEMETRY.metric(String(req.name || ""), Number(req.value || 0), labels);
          return checkDeadline() ? 0 : ECANCELED;
        } catch {
          return EPERM;
        }
      }),

      weir_telemetry_set_attr: new WebAssembly.Suspending(async (inPtr, inLen) => {
        try {
          if (!checkDeadline()) return ECANCELED;
          const rd = readWasmBytes(memory, inPtr, inLen, MAX_HOST_INPUT_BYTES);
          if (!rd.ok) {
            if (rd.fatal) bridgeViolation = true;
            return rd.code;
          }
          const req = parseJsonBytes(rd.bytes);
          if (!isPlainObject(req)) return EINVAL;
          if (!callEnv.TELEMETRY) return EACCES;
          await callEnv.TELEMETRY.setAttr(String(req.key || ""), req.value ?? "");
          return checkDeadline() ? 0 : ECANCELED;
        } catch {
          return EPERM;
        }
      }),

      weir_crypto_hmac: new WebAssembly.Suspending(async (inPtr, inLen, outPtr, outCap) => {
        try {
          if (!checkDeadline()) return ECANCELED;
          if (!CRYPTO_ENABLED || !callEnv.CRYPTO) return EACCES;
          const rd = readWasmBytes(memory, inPtr, inLen, MAX_HOST_INPUT_BYTES);
          if (!rd.ok) {
            if (rd.fatal) bridgeViolation = true;
            return rd.code;
          }
          const preCheck = writeWasmBytes(memory, outPtr, outCap, new Uint8Array(0));
          if (preCheck.fatal) {
            bridgeViolation = true;
            return preCheck.code;
          }
          const req = parseJsonBytes(rd.bytes);
          if (!isPlainObject(req) || typeof req.key_ref !== "string") return EINVAL;
          const hex = await callEnv.CRYPTO.hmacSha256(req.key_ref, String(req.input ?? ""));
          if (!checkDeadline()) return ECANCELED;
          const outBytes = textEncoder.encode(String(hex));
          const wr = writeWasmBytes(memory, outPtr, outCap, outBytes);
          if (wr.fatal) bridgeViolation = true;
          return wr.code;
        } catch (err) {
          return String(err).toLowerCase().includes("denied") ? EACCES : EPERM;
        }
      }),

      weir_crypto_verify: new WebAssembly.Suspending(async (inPtr, inLen) => {
        try {
          if (!checkDeadline()) return ECANCELED;
          if (!CRYPTO_ENABLED || !callEnv.CRYPTO) return EACCES;
          const rd = readWasmBytes(memory, inPtr, inLen, MAX_HOST_INPUT_BYTES);
          if (!rd.ok) {
            if (rd.fatal) bridgeViolation = true;
            return rd.code;
          }
          const req = parseJsonBytes(rd.bytes);
          if (!isPlainObject(req) || typeof req.key_ref !== "string") return EINVAL;
          const valid = await callEnv.CRYPTO.verifyHmac(
            req.key_ref,
            String(req.input ?? ""),
            String(req.expected_hex ?? ""),
          );
          if (!checkDeadline()) return ECANCELED;
          return valid ? 1 : 0;
        } catch (err) {
          return String(err).toLowerCase().includes("denied") ? EACCES : EPERM;
        }
      }),

      weir_crypto_tokenize: new WebAssembly.Suspending(async (inPtr, inLen, outPtr, outCap) => {
        try {
          if (!checkDeadline()) return ECANCELED;
          if (!CRYPTO_ENABLED || !callEnv.CRYPTO) return EACCES;
          const rd = readWasmBytes(memory, inPtr, inLen, MAX_HOST_INPUT_BYTES);
          if (!rd.ok) {
            if (rd.fatal) bridgeViolation = true;
            return rd.code;
          }
          const preCheck = writeWasmBytes(memory, outPtr, outCap, new Uint8Array(0));
          if (preCheck.fatal) {
            bridgeViolation = true;
            return preCheck.code;
          }
          const req = parseJsonBytes(rd.bytes);
          if (!isPlainObject(req) || typeof req.key_ref !== "string") return EINVAL;
          const tok = await callEnv.CRYPTO.tokenize(req.key_ref, String(req.value ?? ""));
          if (!checkDeadline()) return ECANCELED;
          const outBytes = textEncoder.encode(String(tok));
          const wr = writeWasmBytes(memory, outPtr, outCap, outBytes);
          if (wr.fatal) bridgeViolation = true;
          return wr.code;
        } catch (err) {
          return String(err).toLowerCase().includes("denied") ? EACCES : EPERM;
        }
      }),

      weir_http_fetch: new WebAssembly.Suspending(async (inPtr, inLen, outPtr, outCap) => {
        try {
          if (!checkDeadline()) return ECANCELED;
          if (!HTTP_ENABLED) return EACCES;
          // Snapshot input bytes BEFORE any await (eliminates JSPI buffer TOCTOU).
          const rd = readWasmBytes(memory, inPtr, inLen, MAX_HOST_INPUT_BYTES);
          if (!rd.ok) {
            if (rd.fatal) bridgeViolation = true;
            return rd.code;
          }
          const cap = outCap >>> 0;
          const preCheck = writeWasmBytes(memory, outPtr, cap, new Uint8Array(0));
          if (preCheck.fatal) {
            bridgeViolation = true;
            return preCheck.code;
          }
          if (cap === 0) return ENOBUFS;

          const req = parseJsonBytes(rd.bytes);
          if (!isPlainObject(req) || typeof req.url !== "string" || !req.url) return EINVAL;
          let parsedUrl;
          try {
            parsedUrl = new URL(req.url);
          } catch {
            return EINVAL;
          }
          if (parsedUrl.protocol !== "https:" && parsedUrl.protocol !== "http:") {
            return EINVAL;
          }
          const method = String(req.method || "GET").toUpperCase();
          const headers = new Headers();
          if (req.headers !== undefined) {
            if (!isPlainObject(req.headers)) return EINVAL;
            const entries = Object.entries(req.headers);
            if (entries.length > 64) return EINVAL;
            for (const [k, v] of entries) {
              headers.set(String(k), String(v));
            }
          }
          const rem = remainingMs();
          if (rem <= 0) {
            bridgeViolation = true;
            return ECANCELED;
          }
          const init = { method, headers, signal: AbortSignal.timeout(Math.max(1, Math.ceil(rem))) };
          if (method !== "GET" && method !== "HEAD" && typeof req.body === "string" && req.body.length > 0) {
            init.body = req.body;
          }

          // Calls isolate globalThis.fetch so EgressProxy enforces all outbound rules.
          const resp = await globalThis.fetch(parsedUrl.toString(), init);
          if (!checkDeadline()) {
            if (resp.body) {
              try { await resp.body.cancel(); } catch (_) {}
            }
            return ECANCELED;
          }
          const maxBodyBytes = Math.min(cap, MAX_HTTP_RESP_BYTES);
          const declaredLen = Number(resp.headers.get("content-length"));
          if (Number.isFinite(declaredLen) && declaredLen > maxBodyBytes) {
            if (resp.body) {
              try { await resp.body.cancel(); } catch (_) {}
            }
            return ENOBUFS;
          }

          const chunks = [];
          let totalBodyBytes = 0;

          if (resp.body) {
            const reader = resp.body.getReader();
            try {
              while (true) {
                if (!checkDeadline()) {
                  await reader.cancel();
                  return ECANCELED;
                }
                const { done, value } = await reader.read();
                if (done) break;
                if (value && value.byteLength > 0) {
                  totalBodyBytes += value.byteLength;
                  if (totalBodyBytes > maxBodyBytes) {
                    await reader.cancel();
                    return ENOBUFS;
                  }
                  chunks.push(value);
                }
              }
            } finally {
              try { reader.releaseLock(); } catch (_) {}
            }
          }

          const rawBody = new Uint8Array(totalBodyBytes);
          let off = 0;
          for (const c of chunks) {
            rawBody.set(c, off);
            off += c.byteLength;
          }
          const respBodyText = new TextDecoder("utf-8", { fatal: false }).decode(rawBody);
          const envelopeBytes = textEncoder.encode(JSON.stringify({
            status: resp.status,
            body: respBodyText,
          }));
          if (envelopeBytes.byteLength > maxBodyBytes) {
            return ENOBUFS;
          }

          // Re-acquire memory.buffer and re-validate outPtr/outCap AFTER await.
          if (!checkDeadline()) return ECANCELED;
          const wr = writeWasmBytes(memory, outPtr, cap, envelopeBytes);
          if (wr.fatal) bridgeViolation = true;
          return wr.code;
        } catch (err) {
          if (!checkDeadline() || err?.name === "TimeoutError" || err?.name === "AbortError") {
            bridgeViolation = true;
            return ECANCELED;
          }
          return EPERM;
        }
      }),
    },
  };

  try {
    inst = new WebAssembly.Instance(wasmMod, imports);
    if (!(inst.exports.memory instanceof WebAssembly.Memory)) {
      throw new Error("wasm module missing exported memory");
    }
    memory = inst.exports.memory;
    if (memory.buffer.byteLength > MAX_WASM_MEMORY_BYTES) {
      throw new Error("wasm linear memory exceeds limit");
    }
    if (typeof inst.exports.__wasm_call_ctors === "function") {
      inst.exports.__wasm_call_ctors();
      if (memory.buffer.byteLength > MAX_WASM_MEMORY_BYTES) {
        throw new Error("wasm linear memory grew past limit");
      }
    }
    const fn = inst.exports[exportName];
    if (typeof fn !== "function") {
      return defaultResult;
    }
    const rc = await WebAssembly.promising(fn)();
    if (memory.buffer.byteLength > MAX_WASM_MEMORY_BYTES) {
      throw new Error("wasm linear memory grew past limit");
    }
    if (bridgeViolation || rc !== 0 || !resultBytes) {
      throw new Error("wasm interceptor failed");
    }
    const parsed = parseJsonBytes(resultBytes);
    if (!isPlainObject(parsed)) {
      throw new Error("wasm interceptor returned invalid JSON");
    }
    return parsed;
  } finally {
    // Drop all linear memory and instance references immediately so V8 GC reclaims them.
    memory = null;
    resultBytes = null;
    inst = null;
  }
}

export class WeirHookEntrypoint extends WorkerEntrypoint {
  #callEnv(telemetryBinding, cryptoBinding) {
    const out = { TELEMETRY: telemetryBinding || this.env.TELEMETRY };
    const cr = cryptoBinding || this.env.CRYPTO;
    if (cr !== undefined) out.CRYPTO = cr;
    return out;
  }

  async runAuth(payload, telemetryBinding, cryptoBinding, timeoutMs) {
    return await runWasmStage("weir_auth", payload, this.#callEnv(telemetryBinding, cryptoBinding), { decision: "abstain" }, timeoutMs);
  }

  async runPre(payload, telemetryBinding, cryptoBinding, timeoutMs) {
    return await runWasmStage("weir_pre", payload, this.#callEnv(telemetryBinding, cryptoBinding), { action: "pass" }, timeoutMs);
  }

  async runPost(payload, telemetryBinding, cryptoBinding, timeoutMs) {
    return await runWasmStage(
      "weir_post",
      payload,
      this.#callEnv(telemetryBinding, cryptoBinding),
      { mutated: false, aborted: false, events: payload.events },
      timeoutMs,
    );
  }
}

export default {
  fetch() {
    return new Response("Weir Dynamic Worker uses Workers RPC", { status: 404 });
  },
};
`;
}

function stepCacheKey(step) {
  const maxPages = step.wasm_sha256 ? resolveStepWasmMaxPages(step) : 0;
  return `${step.name}:${step.code_sha256 || ""}:${step.wasm_sha256 || ""}:${maxPages}:${step.manifest_sha256}:${step.mode}:${step.secrets_sha256 || ""}`;
}

function makeTelemetryBinding(ctx, step, invocationId) {
  const caps = step.manifest?.capabilities || {};
  return ctx.exports.TelemetryBinding({
    props: {
      interceptorId: step.name,
      version: (step.wasm_sha256 || step.code_sha256 || "").slice(0, 12),
      policy: caps.telemetry || { logs: true, otel: false },
      invocationId,
    },
  });
}

function makeCryptoBinding(ctx, step, invocationId) {
  const caps = step.manifest?.capabilities || {};
  if (!caps.crypto?.enabled) return undefined;
  return ctx.exports.CryptoBinding({
    props: {
      interceptorId: step.name,
      policy: caps.crypto,
      hostKeys: step.host_keys || {},
      invocationId,
    },
  });
}

function resolveStepWasmMaxPages(step) {
  const raw = Number(step?.manifest?.limits?.max_wasm_memory_pages ?? 256);
  if (!Number.isFinite(raw) || raw < 1) return 256;
  return Math.min(HARD_MAX_WASM_PAGES, Math.floor(raw));
}

function getValidatedWasmCopy(wasmSha, step, bundleMap, isPureWasm) {
  const entry = bundleMap?.get(wasmSha) || getWasmBundleEntry(wasmSha);
  if (!entry) {
    throw new Error("wasm bundle missing from cache");
  }
  if (isPureWasm && !entry.pureImportsValid) {
    throw new Error("pure wasm module declares forbidden imports");
  }
  const limitPages = resolveStepWasmMaxPages(step);
  if (entry.initialPages > limitPages || (entry.maxPages !== null && entry.maxPages > limitPages)) {
    throw new Error("wasm bundle memory exceeds step max_wasm_memory_pages");
  }
  // Clamp unbounded Section 5 memories (`flags = 0x00`) to `limitPages` so V8 enforces the cap natively.
  return clampWasmMemoryMax(entry, limitPages);
}

function buildWorkerSpec(ctx, step, invocationId, bundleMap) {
  const caps = step.manifest?.capabilities || {};
  const httpCap = caps.http || { enabled: false };
  const globalOutbound = httpCap.enabled
    ? ctx.exports.EgressProxy({
        props: {
          interceptorId: step.name,
          policy: httpCap,
          mode: step.mode,
          secrets: step.host_secrets || {},
          invocationId,
        },
      })
    : null;

  const envBindings = {};
  if (httpCap.enabled) {
    envBindings.TELEMETRY = makeTelemetryBinding(ctx, step, invocationId);
    const cr = makeCryptoBinding(ctx, step, invocationId);
    if (cr !== undefined) envBindings.CRYPTO = cr;
  }

  const wasmSha = typeof step.wasm_sha256 === "string" ? step.wasm_sha256.trim().toLowerCase() : "";
  const isPureWasm = Boolean(wasmSha) && String(step.manifest?.entry || "").endsWith(".wasm");
  const modules = {
    "__lockdown.js": buildLockdownModule(step.manifest),
  };

  if (isPureWasm) {
    const wasmCopy = getValidatedWasmCopy(wasmSha, step, bundleMap, true);
    modules["__bootstrap.js"] = buildWasmBootstrapShim(step.manifest);
    modules["hook.wasm"] = { wasm: wasmCopy };
  } else {
    modules["__bootstrap.js"] = buildBootstrapShim();
    modules["interceptor.js"] = step.code;
    if (wasmSha) {
      const modName = String(step.wasm_module_name || step.manifest?.wasm || "hook.wasm");
      if (
        !modName ||
        !SAFE_HYBRID_WASM_RE.test(modName) ||
        modName.startsWith("/") ||
        modName.includes("..") ||
        modName.includes("\\") ||
        RESERVED_WORKER_MODULES.has(modName)
      ) {
        throw new Error("invalid hybrid wasm module name");
      }
      const wasmCopy = getValidatedWasmCopy(wasmSha, step, bundleMap, false);
      modules[modName] = { wasm: wasmCopy };
    }
  }

  return {
    compatibilityDate: "2026-12-29",
    mainModule: "__bootstrap.js",
    modules,
    env: envBindings,
    globalOutbound,
    tails: [
      ctx.exports.InterceptorTail({
        props: {
          interceptorId: step.name,
          version: (step.wasm_sha256 || step.code_sha256 || "").slice(0, 12),
        },
      }),
    ],
  };
}

function loadDynamicWorker(env, ctx, step, invocationId, bundleMap) {
  if (step.manifest?.capabilities?.http?.enabled) {
    // Load an isolated per-invocation worker so EgressProxy, Telemetry, and Crypto bind exclusively to invocationId.
    return {
      stub: env.LOADER.load(buildWorkerSpec(ctx, step, invocationId, bundleMap)),
      telemetryBinding: undefined,
      cryptoBinding: undefined,
    };
  }
  // Keep network-blind isolates warm via LOADER.get and pass per-invocation Telemetry + Crypto RPC stubs.
  const cacheKey = stepCacheKey(step);
  const stub = env.LOADER.get(cacheKey, async () => buildWorkerSpec(ctx, step, null, bundleMap));
  return {
    stub,
    telemetryBinding: makeTelemetryBinding(ctx, step, invocationId),
    cryptoBinding: makeCryptoBinding(ctx, step, invocationId),
  };
}

async function runWithStepBudget(env, ctx, step, bundleMap, fn) {
  const invocationId = crypto.randomUUID();
  const maxEgress = normalizeBudgetLimit(step.manifest?.capabilities?.http?.max_requests, 2);
  const maxMetrics = normalizeBudgetLimit(step.manifest?.capabilities?.telemetry?.max_custom_metrics, 4);
  beginInvocationBudget(invocationId, maxEgress, maxMetrics);
  try {
    const { stub, telemetryBinding, cryptoBinding } = loadDynamicWorker(env, ctx, step, invocationId, bundleMap);
    const ep = stub.getEntrypoint("WeirHookEntrypoint");
    return await fn(ep, telemetryBinding, cryptoBinding);
  } finally {
    endInvocationBudget(invocationId);
  }
}

async function withTimeout(promise, timeoutMs) {
  // Absorb late rejections from an orphaned RPC if timeoutPromise wins the race.
  Promise.resolve(promise).catch(() => {});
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

const MAX_DECISION_TEXT_CHARS = 1024;
const MAX_DECISION_GROUPS = 64;
const MAX_DECISION_EVENTS = 4096;
const MAX_MUTATED_BODY_BYTES = 12 * 1024 * 1024;

function sanitizeHttpStatus(raw, fallback) {
  const n = Math.floor(Number(raw));
  return Number.isFinite(n) && n >= 100 && n <= 599 ? n : fallback;
}

function sanitizeNonNegInt(raw) {
  const n = Math.floor(Number(raw));
  return Number.isFinite(n) && n >= 0 ? n : 0;
}

function sanitizeDecisionText(raw, fallback) {
  if (typeof raw !== "string" || !raw) return fallback;
  return raw.length > MAX_DECISION_TEXT_CHARS ? raw.slice(0, MAX_DECISION_TEXT_CHARS) : raw;
}

function sanitizeStringArray(raw, fallback) {
  if (!Array.isArray(raw)) return fallback;
  return raw
    .filter((item) => typeof item === "string")
    .slice(0, MAX_DECISION_GROUPS)
    .map((s) => (s.length > 256 ? s.slice(0, 256) : s));
}

function sanitizeCanonicalEvents(raw) {
  if (!Array.isArray(raw) || raw.length > MAX_DECISION_EVENTS) return null;
  const out = [];
  let totalChars = 0;
  for (const item of raw) {
    if (!item || typeof item !== "object" || Array.isArray(item)) return null;
    const delta = typeof item.delta === "string" ? item.delta : "";
    const rawSse = typeof item.raw_sse === "string" ? item.raw_sse : "";
    totalChars += delta.length + rawSse.length;
    if (totalChars > MAX_MUTATED_BODY_BYTES) return null;
    out.push({
      event_type: typeof item.event_type === "string" ? item.event_type.slice(0, 64) : "text_delta",
      delta,
      raw_sse: rawSse,
      input_tokens: sanitizeNonNegInt(item.input_tokens),
      output_tokens: sanitizeNonNegInt(item.output_tokens),
    });
  }
  return out;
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

    // Fail closed on IPC authentication: require constant-time Bearer token matching env.IPC_TOKEN.
    const expectedToken = typeof env?.IPC_TOKEN === "string" ? env.IPC_TOKEN : "";
    if (expectedToken.length < 32) {
      return Response.json({ error: "ipc_not_configured" }, { status: 503 });
    }
    const providedToken = extractBearer(request.headers.get("authorization"));
    if (!providedToken || !(await timingSafeStringEqual(providedToken, expectedToken))) {
      return Response.json({ error: "unauthorized" }, { status: 401 });
    }

    if (url.pathname === "/bundles") {
      return handleBundleUpload(request);
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return Response.json({ error: "invalid_json" }, { status: 400 });
    }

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

function buildAuthPayloadForStep(body, step) {
  const authCap = step.manifest?.capabilities?.auth || {};
  return {
    route: body.route,
    upstream: body.upstream,
    key_fingerprint: body.key_fingerprint,
    admission_token: authCap.read_admission_token ? (body.admission_token || "") : "",
    authorization_header: authCap.read_upstream_authorization ? (body.authorization_header || "") : "",
    baseline: body.baseline,
  };
}

async function handleAuth(body, env, ctx) {
  const tapSteps = Array.isArray(body.tap_steps) ? body.tap_steps : [];
  const inlineSteps = Array.isArray(body.inline_steps)
    ? body.inline_steps
    : (Array.isArray(body.steps) ? body.steps : []);
  const { error: bundleErr, bundles: bundleMap } = snapshotStepBundlesOrResponse(inlineSteps, tapSteps);
  if (bundleErr) return bundleErr;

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

  // Fire tap auth hooks asynchronously via ctx.waitUntil(); they can never reject or mutate principal.
  for (const tapStep of tapSteps) {
    const tapPayload = structuredClone(buildAuthPayloadForStep(body, tapStep));
    const tapTimeout = tapStep.timeout_ms || 1500;
    ctx.waitUntil((async () => {
      try {
        await runWithStepBudget(env, ctx, tapStep, bundleMap, async (ep, telemetryBinding, cryptoBinding) => {
          await withTimeout(ep.runAuth(tapPayload, telemetryBinding, cryptoBinding, tapTimeout), tapTimeout);
        });
      } catch (err) {
        console.warn(JSON.stringify({
          event: "weir.tap.error",
          stage: "auth",
          interceptor: tapStep.name,
          error: redactString(String(err)),
        }));
      }
    })());
  }

  for (const step of inlineSteps) {
    const t0 = performance.now();
    const stepTimeout = step.timeout_ms || 40;
    try {
      const payloadForStep = buildAuthPayloadForStep(body, step);
      const res = await runWithStepBudget(env, ctx, step, bundleMap, async (ep, telemetryBinding, cryptoBinding) => {
        return await withTimeout(ep.runAuth(payloadForStep, telemetryBinding, cryptoBinding, stepTimeout), stepTimeout);
      });
      const elapsed = Number((performance.now() - t0).toFixed(3));
      const canMutate = Boolean(step.manifest?.capabilities?.mutate);
      const dec = typeof res?.decision === "string" ? res.decision : "abstain";

      if ((dec === "reject" || dec === "allow") && !canMutate) {
        timings.push({
          id: step.name,
          mode: "inline",
          duration_ms: elapsed,
          outcome: "abstain",
          max_batch_ms: 0,
          error: "mutate capability denied",
        });
        continue;
      }

      timings.push({ id: step.name, mode: "inline", duration_ms: elapsed, outcome: dec, max_batch_ms: 0, error: "" });

      if (dec === "reject") {
        finalDecision = {
          ...finalDecision,
          decision: "reject",
          status: sanitizeHttpStatus(res.status, 403),
          reason: redactString(sanitizeDecisionText(res.reason, "Rejected by auth interceptor")),
        };
        break;
      }
      if (dec === "allow") {
        finalDecision = {
          decision: "allow",
          status: 200,
          reason: "",
          user: sanitizeDecisionText(res.user, finalDecision.user),
          groups: sanitizeStringArray(res.groups, finalDecision.groups),
          upstream_auth_header: sanitizeDecisionText(res.upstream_auth_header, finalDecision.upstream_auth_header),
          upstream_auth_value: typeof res.upstream_auth_value === "string" && res.upstream_auth_value
            ? res.upstream_auth_value.slice(0, 8192)
            : finalDecision.upstream_auth_value,
        };
      }
    } catch (err) {
      const elapsed = Number((performance.now() - t0).toFixed(3));
      const outcome = step.failure === "fail_closed" ? "fail_closed" : "fail_open";
      const safeErr = redactString(String(err));
      console.error(JSON.stringify({
        event: "weir.interceptor.error",
        stage: "auth",
        interceptor: step.name,
        outcome,
        error: safeErr,
      }));
      timings.push({ id: step.name, mode: "inline", duration_ms: elapsed, outcome, max_batch_ms: 0, error: safeErr });
      if (step.failure === "fail_closed") {
        finalDecision = {
          ...finalDecision,
          decision: "reject",
          status: 503,
          reason: "Auth interceptor failed",
        };
        break;
      }
    }
  }

  return Response.json({ ...finalDecision, timings });
}

async function handlePre(body, env, ctx) {
  const tapSteps = Array.isArray(body.tap_steps) ? body.tap_steps : [];
  const inlineSteps = Array.isArray(body.inline_steps) ? body.inline_steps : [];
  const { error: bundleErr, bundles: bundleMap } = snapshotStepBundlesOrResponse(inlineSteps, tapSteps);
  if (bundleErr) return bundleErr;

  const timings = [];
  let currentReq = { ...body.request };
  let mutated = false;
  let rawBodyMutated = false;
  let elapsedInlineBudget = 0;
  const budgetMs = body.inline_budget_ms || 150;

  // Fire tap interceptors asynchronously on an immutable snapshot only when tap steps exist.
  if (tapSteps.length > 0) {
    const preTapSnapshot = structuredClone(currentReq);
    for (const tapStep of tapSteps) {
      const tapTimeout = tapStep.timeout_ms || 1500;
      ctx.waitUntil((async () => {
        try {
          await runWithStepBudget(env, ctx, tapStep, bundleMap, async (ep, telemetryBinding, cryptoBinding) => {
            await withTimeout(
              ep.runPre({ request: preTapSnapshot, principal: body.principal }, telemetryBinding, cryptoBinding, tapTimeout),
              tapTimeout,
            );
          });
        } catch (err) {
          console.warn(JSON.stringify({
            event: "weir.tap.error",
            stage: "pre",
            interceptor: tapStep.name,
            error: redactString(String(err)),
          }));
        }
      })());
    }
  }

  for (const step of inlineSteps) {
    if (elapsedInlineBudget >= budgetMs) {
      const outcome = step.failure === "fail_closed" ? "budget_exceeded" : "fail_open";
      timings.push({ id: step.name, mode: "inline", duration_ms: 0, outcome, max_batch_ms: 0, error: "inline_budget_ms exceeded" });
      if (step.failure === "fail_closed") {
        return Response.json({
          action: "reject",
          status: 503,
          code: "inline_budget_exceeded",
          message: "Inline interceptor budget exceeded",
          mutated_body: "",
          mutated_input_text: "",
          timings,
        });
      }
      continue;
    }

    const t0 = performance.now();
    const stepTimeout = step.timeout_ms || 50;
    try {
      const res = await runWithStepBudget(env, ctx, step, bundleMap, async (ep, telemetryBinding, cryptoBinding) => {
        return await withTimeout(
          ep.runPre({ request: currentReq, principal: body.principal }, telemetryBinding, cryptoBinding, stepTimeout),
          stepTimeout,
        );
      });
      const elapsed = Number((performance.now() - t0).toFixed(3));
      elapsedInlineBudget += elapsed;

      const canMutate = Boolean(step.manifest?.capabilities?.mutate);
      const action = typeof res?.action === "string" ? res.action : "pass";

      if ((action === "reject" || action === "mutate") && !canMutate) {
        timings.push({ id: step.name, mode: "inline", duration_ms: elapsed, outcome: "pass", max_batch_ms: 0, error: "mutate capability denied" });
        continue;
      }

      timings.push({ id: step.name, mode: "inline", duration_ms: elapsed, outcome: action, max_batch_ms: 0, error: "" });

      if (action === "reject") {
        return Response.json({
          action: "reject",
          status: sanitizeHttpStatus(res.status, 403),
          code: sanitizeDecisionText(res.code, "policy_rejected"),
          message: redactString(sanitizeDecisionText(res.message, "Rejected by pre-inference interceptor")),
          mutated_body: "",
          mutated_input_text: "",
          timings,
        });
      }
      if (action === "mutate") {
        if (
          (typeof res.raw_body === "string" && res.raw_body.length > MAX_MUTATED_BODY_BYTES) ||
          (typeof res.input_text === "string" && res.input_text.length > MAX_MUTATED_BODY_BYTES)
        ) {
          throw new Error("pre interceptor mutated body exceeds size limit");
        }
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
      const safeErr = redactString(String(err));
      console.error(JSON.stringify({
        event: "weir.interceptor.error",
        stage: "pre",
        interceptor: step.name,
        outcome,
        error: safeErr,
      }));
      timings.push({ id: step.name, mode: "inline", duration_ms: elapsed, outcome, max_batch_ms: 0, error: safeErr });
      if (step.failure === "fail_closed") {
        return Response.json({
          action: "reject",
          status: 503,
          code: "pre_interceptor_error",
          message: "Pre-inference interceptor failed",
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
  const tapSteps = Array.isArray(body.tap_steps) ? body.tap_steps : [];
  const inlineSteps = Array.isArray(body.inline_steps) ? body.inline_steps : [];
  const { error: bundleErr, bundles: bundleMap } = snapshotStepBundlesOrResponse(inlineSteps, tapSteps);
  if (bundleErr) return bundleErr;

  const timings = [];
  let currentEvents = Array.isArray(body.events) ? body.events : [];
  let mutated = false;

  // Fan out tap interceptors asynchronously via ctx.waitUntil() only when tap steps exist.
  if (tapSteps.length > 0) {
    const tapSnapshot = structuredClone(currentEvents);
    for (const tapStep of tapSteps) {
      const tapTimeout = tapStep.timeout_ms || 1500;
      ctx.waitUntil((async () => {
        const t0 = performance.now();
        try {
          await runWithStepBudget(env, ctx, tapStep, bundleMap, async (ep, telemetryBinding, cryptoBinding) => {
            await withTimeout(
              ep.runPost(
                {
                  events: tapSnapshot,
                  principal: body.principal,
                  upstream: body.upstream,
                  model: body.model,
                  holdback_bytes: 0,
                },
                telemetryBinding,
                cryptoBinding,
                tapTimeout,
              ),
              tapTimeout,
            );
          });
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
            error: redactString(String(err)),
            duration_ms: Number((performance.now() - t0).toFixed(3)),
          }));
        }
      })());
    }
  }

  let elapsedInlineBudget = 0;
  const budgetMs = body.inline_budget_ms || 150;

  for (const step of inlineSteps) {
    if (elapsedInlineBudget >= budgetMs) {
      const outcome = step.failure === "fail_closed" ? "budget_exceeded" : "fail_open";
      timings.push({ id: step.name, mode: "inline", duration_ms: 0, outcome, max_batch_ms: 0, error: "inline_budget_ms exceeded" });
      if (step.failure === "fail_closed") {
        return Response.json({
          aborted: true,
          abort_status: 503,
          abort_code: "inline_budget_exceeded",
          abort_message: "Inline interceptor budget exceeded",
          mutated: false,
          events: [],
          timings,
        });
      }
      continue;
    }

    const t0 = performance.now();
    const stepTimeout = step.timeout_ms || 50;
    try {
      const res = await runWithStepBudget(env, ctx, step, bundleMap, async (ep, telemetryBinding, cryptoBinding) => {
        return await withTimeout(
          ep.runPost(
            {
              events: currentEvents,
              principal: body.principal,
              upstream: body.upstream,
              model: body.model,
              holdback_bytes: step.holdback_bytes || 0,
            },
            telemetryBinding,
            cryptoBinding,
            stepTimeout,
          ),
          stepTimeout,
        );
      });
      const elapsed = Number((performance.now() - t0).toFixed(3));
      elapsedInlineBudget += elapsed;
      const canMutate = Boolean(step.manifest?.capabilities?.mutate);

      if ((res?.aborted || res?.action === "abort") && canMutate) {
        timings.push({ id: step.name, mode: "inline", duration_ms: elapsed, outcome: "abort", max_batch_ms: elapsed, error: "" });
        return Response.json({
          aborted: true,
          abort_status: sanitizeHttpStatus(res.abort_status ?? res.status, 451),
          abort_code: sanitizeDecisionText(
            typeof res.abort_code === "string" && res.abort_code ? res.abort_code : res.code,
            "policy_violation",
          ),
          abort_message: redactString(sanitizeDecisionText(
            typeof res.abort_message === "string" && res.abort_message ? res.abort_message : res.message,
            "Aborted by post-inference interceptor",
          )),
          mutated: false,
          events: [],
          timings,
        });
      }

      if (res?.mutated && canMutate) {
        const sanitizedEvents = sanitizeCanonicalEvents(res.events);
        if (!sanitizedEvents) {
          throw new Error("post interceptor returned malformed events array");
        }
        mutated = true;
        currentEvents = sanitizedEvents;
        timings.push({ id: step.name, mode: "inline", duration_ms: elapsed, outcome: "mutate", max_batch_ms: elapsed, error: "" });
      } else {
        timings.push({ id: step.name, mode: "inline", duration_ms: elapsed, outcome: "pass", max_batch_ms: elapsed, error: "" });
      }
    } catch (err) {
      const elapsed = Number((performance.now() - t0).toFixed(3));
      elapsedInlineBudget += elapsed;
      const outcome = step.failure === "fail_closed" ? "fail_closed" : "fail_open";
      const safeErr = redactString(String(err));
      console.error(JSON.stringify({
        event: "weir.interceptor.error",
        stage: "post",
        interceptor: step.name,
        outcome,
        error: safeErr,
      }));
      timings.push({ id: step.name, mode: "inline", duration_ms: elapsed, outcome, max_batch_ms: 0, error: safeErr });
      if (step.failure === "fail_closed") {
        return Response.json({
          aborted: true,
          abort_status: 503,
          abort_code: "post_interceptor_error",
          abort_message: "Post-inference interceptor failed",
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
