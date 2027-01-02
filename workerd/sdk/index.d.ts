/**
 * @weir/sdk — TypeScript definitions for authoring Weir Dynamic Worker interceptors.
 *
 * Interceptors export a default object implementing any combination of:
 *   - `onAuth(req, ctx, env)`
 *   - `onPreInference(req, ctx, env)`
 *   - `onPostStream(events, ctx, env)`
 *
 * Source of truth: https://github.com/elithrar/weir/blob/main/workerd/sdk/index.d.ts
 * Published URL:   https://weir.questionable.services/types/weir-sdk.d.ts
 */

export type MaybePromise<T> = T | Promise<T>;

export type AuthSource = "passthrough" | "managed" | "exchange";

export type UpstreamProtocol =
  | "openai_responses"
  | "openai_chat"
  | "anthropic_messages"
  | "gemini"
  | "vertex_model_garden"
  | "bedrock_converse"
  | "opencode";

export type UpstreamAuthHeader = "authorization" | "x-api-key" | "x-goog-api-key";

export type LogLevel = "debug" | "info" | "warn" | "error";

export type CanonicalEventType =
  | "text_delta"
  | "reasoning_delta"
  | "tool_call_delta"
  | "usage"
  | "done"
  | "error"
  | "passthrough";

/** Resolved caller identity attached to pre and post stages and auth baseline. */
export interface Principal {
  user: string;
  groups: string[];
  /** Non-reversible 12-hex-char prefix of SHA-256(credential), or "" if anonymous. */
  key_fingerprint: string;
  auth_source: AuthSource;
  /** Always "" on untrusted interceptor IPC payloads (host-only for upstream stamping). */
  upstream_user_hash: string;
}

/** Input payload delivered to `onAuth(req, ctx, env)`. */
export interface AuthRequest {
  route: string;
  upstream: string;
  key_fingerprint: string;
  /** Populated only when manifest grants `capabilities.auth.read_admission_token: true`. */
  admission_token: string;
  /** Populated only when manifest grants `capabilities.auth.read_upstream_authorization: true`. */
  authorization_header: string;
  baseline: Principal;
}

/** Normalized request projection delivered to `onPreInference(req, ctx, env)`. */
export interface CanonicalRequest {
  route: string;
  upstream: string;
  protocol: UpstreamProtocol;
  model: string;
  stream: boolean;
  input_text: string;
  /**
   * Raw JSON request body. Large embedded base64 / data-URI media fields above
   * `server.media_ipc_max_field_bytes` are replaced with `[weir:media_omitted ...]`
   * placeholders on IPC while Weir preserves the original bytes for upstream dispatch.
   */
  raw_body: string;
}

/** Normalized SSE/JSON event delivered to `onPostStream(events, ctx, env)`. */
export interface CanonicalEvent {
  event_type: CanonicalEventType;
  delta: string;
  /** Preserved verbatim on pass-through; set to "" when mutating `delta`. */
  raw_sse: string;
  input_tokens: number;
  output_tokens: number;
}

/** Host-scoped telemetry stub (`env.TELEMETRY` / `ctx.telemetry`). Automatically scrubs tokens/secrets. */
export interface TelemetryBinding {
  log(level: LogLevel, message: string, fields?: Record<string, unknown>): Promise<void>;
  metric(name: string, value: number, labels?: Record<string, string | number | boolean>): Promise<void>;
  setAttr(key: string, value: string | number | boolean | null): Promise<void>;
}

/**
 * Host-managed keyed crypto binding (`env.CRYPTO` / `ctx.crypto`).
 * Present only when `capabilities.crypto.enabled: true` and keys are granted via `interceptor_grants`.
 * Raw key material never enters the V8 isolate.
 */
export interface CryptoBinding {
  /** Computes domain-separated HMAC-SHA256 (`"weir:hmac:v1:"` prefix) as 64 lowercase hex chars. */
  hmacSha256(keyRef: string, input: string): Promise<string>;
  /** Verifies an HMAC-SHA256 hex digest in constant time via `crypto.subtle.verify`. */
  verifyHmac(keyRef: string, input: string, expectedHex: string): Promise<boolean>;
  /** Derives a domain-separated 128-bit pseudonymous token (`"tok_"` + 32 hex chars). */
  tokenize(keyRef: string, value: string): Promise<string>;
}

/** Bindings injected into every Dynamic Worker interceptor isolate. */
export interface WeirEnv {
  readonly TELEMETRY: TelemetryBinding;
  readonly CRYPTO?: CryptoBinding;
}

export interface AuthAllowPatch {
  user?: string;
  groups?: string[];
  /** Restricted to `authorization`, `x-api-key`, or `x-goog-api-key`. */
  upstream_auth_header?: UpstreamAuthHeader;
  upstream_auth_value?: string;
}

export type AuthDecision =
  | ({ decision: "allow" } & AuthAllowPatch)
  | { decision: "reject"; status?: number; reason?: string }
  | { decision: "abstain" };

export interface PreMutatePatch {
  input_text?: string;
  raw_body?: string;
}

export type PreDecision =
  | { action: "pass" }
  | ({ action: "mutate" } & PreMutatePatch)
  | { action: "reject"; status?: number; code?: string; message?: string };

export interface PostStreamResult {
  mutated: boolean;
  aborted: false;
  events: CanonicalEvent[];
}

export interface PostAbortResult {
  mutated?: false;
  aborted: true;
  abort_status?: number;
  abort_code?: string;
  abort_message?: string;
  events?: CanonicalEvent[];
}

export type PostDecision = PostStreamResult | PostAbortResult;

/** Context object passed to `onAuth`. Requires `capabilities.mutate: true` for `allow`/`deny`. */
export interface AuthContext {
  readonly stage: "auth";
  readonly telemetry: TelemetryBinding;
  readonly crypto?: CryptoBinding;
  allow(patch?: AuthAllowPatch): AuthDecision;
  deny(status?: number, reason?: string): AuthDecision;
  abstain(): AuthDecision;
}

/** Context object passed to `onPreInference`. Requires `capabilities.mutate: true` for `mutate`/`reject`. */
export interface PreContext {
  readonly stage: "pre";
  readonly principal: Principal;
  readonly telemetry: TelemetryBinding;
  readonly crypto?: CryptoBinding;
  pass(): PreDecision;
  mutate(patch: PreMutatePatch): PreDecision;
  reject(status?: number, code?: string, message?: string): PreDecision;
}

/** Context object passed to `onPostStream`. Requires `capabilities.mutate: true` to mutate or abort. */
export interface PostContext {
  readonly stage: "post";
  readonly principal: Principal;
  readonly upstream: string;
  readonly model: string;
  readonly holdbackBytes: number;
  readonly telemetry: TelemetryBinding;
  readonly crypto?: CryptoBinding;
  abort(status?: number, code?: string, message?: string): PostAbortResult;
}

/** Default export contract for a Weir Dynamic Worker interceptor module. */
export interface WeirInterceptor {
  onAuth?(req: AuthRequest, ctx: AuthContext, env: WeirEnv): MaybePromise<AuthDecision>;
  onPreInference?(req: CanonicalRequest, ctx: PreContext, env: WeirEnv): MaybePromise<PreDecision>;
  onPostStream?(events: CanonicalEvent[], ctx: PostContext, env: WeirEnv): MaybePromise<PostDecision>;
}

/** Zero-overhead identity helper that gives full type inference for a Weir interceptor export. */
export function defineInterceptor<T extends WeirInterceptor>(interceptor: T): T;

/**
 * Runs a cross-chunk streaming transform with a sliding `holdbackBytes` lookahead window
 * so redaction patterns (SSNs, API keys, secrets) spanning token boundaries are caught cleanly.
 */
export function transformTextStream(
  events: readonly CanonicalEvent[],
  transformFn: (chunk: string) => string,
  holdbackBytes?: number,
): PostStreamResult;

/**
 * Instantiates a pre-compiled `WebAssembly.Module` fresh for a single invocation,
 * runs `__wasm_call_ctors()` if exported, awaits `fn(instance)`, and drops references
 * in `finally`. Always instantiate per call in hybrid JS + Wasm hooks (`manifest.wasm`);
 * never share a module-level `WebAssembly.Instance` across concurrent requests.
 */
export function withWasmInstance<T>(
  wasmModule: WebAssembly.Module,
  imports: WebAssembly.Imports,
  fn: (instance: WebAssembly.Instance) => MaybePromise<T>,
): Promise<T>;
