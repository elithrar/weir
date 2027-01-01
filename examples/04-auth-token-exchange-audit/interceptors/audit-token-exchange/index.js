// Tri-state auth hook (allow | deny | abstain) using host-managed env.CRYPTO for pseudonymous audit IDs.
export default {
  async onAuth(req, ctx) {
    // 1. If no corporate admission token is present, abstain so baseline fingerprint/OIDC/passthrough runs.
    if (!req.admission_token) {
      return ctx.abstain();
    }

    // 2. Reject revoked prefix explicitly (never falls back).
    if (req.admission_token.startsWith("weir_revoked_")) {
      await ctx.telemetry.log("warn", "blocked revoked admission token", {
        fingerprint: req.key_fingerprint,
        route: req.route,
      });
      return ctx.deny(401, "Admission token has been revoked");
    }

    // 3. Derive a pseudonymous audit token via host-managed HMAC (key material never enters this isolate).
    const auditId = await ctx.crypto.tokenize("audit-hmac-v1", req.key_fingerprint || req.admission_token);
    await ctx.telemetry.log("info", "auth token exchanged", {
      audit_id: auditId,
      route: req.route,
      upstream: req.upstream,
    });
    await ctx.telemetry.metric("auth.exchanges", 1, { upstream: req.upstream });

    // 4. Admit caller with enriched groups and exchange credential for upstream call.
    return ctx.allow({
      user: auditId,
      groups: ["enterprise-prod", "audited"],
      upstream_auth_header: "authorization",
      upstream_auth_value: req.authorization_header || "Bearer exchanged-upstream-key",
    });
  },
};
