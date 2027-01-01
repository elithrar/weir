// Async tap calling Cloudflare Clef-flash decision model out-of-band (zero TTFT impact).
const ACCOUNT_ID = "your-cloudflare-account-id";

export default {
  async onPostStream(events, ctx) {
    const fullText = events
      .filter((e) => e.event_type === "text_delta")
      .map((e) => e.delta)
      .join("");

    if (!fullText) return { mutated: false, aborted: false, events };

    // Authorization header is injected by EgressProxy from secret:cf_workers_ai_token.
    const resp = await fetch(
      `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_ID}/ai/run/@cf/cloudflare/clef-flash`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          state: fullText,
          questions: [
            { id: "contains_secret", type: "boolean", question: "Does the output leak credentials or private keys?" },
            { id: "category", type: "enum", options: ["safe", "sensitive", "violation"] },
          ],
        }),
      },
    );

    if (resp.ok) {
      const decision = await resp.json();
      await ctx.telemetry.setAttr("clef.status", "ok");
      await ctx.telemetry.log("info", "clef classification complete", {
        model: ctx.model,
        user: ctx.principal?.user,
        decision,
      });
    } else {
      await ctx.telemetry.log("warn", "clef classification non-200", { status: resp.status });
    }

    return { mutated: false, aborted: false, events };
  },
};
