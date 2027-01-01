// Network-blind inline PII redactor for both pre-inference prompts and streaming post-inference tokens.
const PATTERNS = [
  { name: "ssn", re: /\b\d{3}-\d{2}-\d{4}\b/g, replacement: "[REDACTED_SSN]" },
  { name: "email", re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, replacement: "[REDACTED_EMAIL]" },
  { name: "api_key", re: /\bsk-[A-Za-z0-9_-]{12,}\b/g, replacement: "[REDACTED_KEY]" },
];

function redactText(text) {
  let out = text;
  let count = 0;
  for (const p of PATTERNS) {
    out = out.replace(p.re, () => {
      count += 1;
      return p.replacement;
    });
  }
  return { text: out, count };
}

export default {
  async onPreInference(req, ctx) {
    if (!req.input_text) return ctx.pass();
    const { text, count } = redactText(req.input_text);
    if (count === 0) return ctx.pass();

    await ctx.telemetry.metric("pii.redactions", count, { stage: "pre" });
    return ctx.mutate({ input_text: text });
  },

  async onPostStream(events, ctx) {
    const holdbackBytes = ctx.holdbackBytes || 64;
    let holdback = "";
    let mutated = false;
    let totalRedactions = 0;
    const out = [];

    for (const ev of events) {
      if (ev.event_type !== "text_delta") {
        if (holdback.length > 0 && (ev.event_type === "done" || ev.event_type === "usage")) {
          const r = redactText(holdback);
          totalRedactions += r.count;
          if (r.text !== holdback) mutated = true;
          out.push({ event_type: "text_delta", delta: r.text, raw_sse: "", input_tokens: 0, output_tokens: 0 });
          holdback = "";
        }
        out.push(ev);
        continue;
      }

      const combined = holdback + (ev.delta || "");
      const safeLen = Math.max(0, combined.length - holdbackBytes);
      if (safeLen > 0) {
        const slice = combined.slice(0, safeLen);
        const r = redactText(slice);
        totalRedactions += r.count;
        if (r.text !== slice) mutated = true;
        out.push({
          event_type: "text_delta",
          delta: r.text,
          raw_sse: !mutated && holdback.length === 0 ? ev.raw_sse : "",
          input_tokens: 0,
          output_tokens: 0,
        });
      }
      holdback = combined.slice(safeLen);
    }

    if (holdback.length > 0) {
      const r = redactText(holdback);
      totalRedactions += r.count;
      if (r.text !== holdback) mutated = true;
      out.push({ event_type: "text_delta", delta: r.text, raw_sse: "", input_tokens: 0, output_tokens: 0 });
    }

    if (totalRedactions > 0) {
      await ctx.telemetry.metric("pii.redactions", totalRedactions, { stage: "post" });
    }
    return { mutated, aborted: false, events: out };
  },
};
