// Zero-network tap logging per-provider token & billing attribution via env.TELEMETRY.
export default {
  async onPostStream(events, ctx) {
    let inputTokens = 0;
    let outputTokens = 0;
    for (const ev of events) {
      if (ev.input_tokens) inputTokens = ev.input_tokens;
      if (ev.output_tokens) outputTokens = ev.output_tokens;
    }

    await ctx.telemetry.metric("provider.output_tokens", outputTokens, {
      upstream: ctx.upstream,
      model: ctx.model,
      auth_source: ctx.principal?.auth_source || "passthrough",
    });
    await ctx.telemetry.log("info", "inference completed", {
      upstream: ctx.upstream,
      model: ctx.model,
      auth_source: ctx.principal?.auth_source,
      input_tokens: inputTokens,
      output_tokens: outputTokens,
    });
    return { mutated: false, aborted: false, events };
  },
};
