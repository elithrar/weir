// Async tap exporting normalized inference metadata and token usage to an OLAP HTTP sink.
export default {
  async onPostStream(events, ctx) {
    let inputTokens = 0;
    let outputTokens = 0;
    let chars = 0;

    for (const ev of events) {
      if (ev.event_type === "text_delta") chars += (ev.delta || "").length;
      if (ev.input_tokens) inputTokens = ev.input_tokens;
      if (ev.output_tokens) outputTokens = ev.output_tokens;
    }

    const row = {
      ts: new Date().toISOString(),
      upstream: ctx.upstream,
      model: ctx.model,
      user: ctx.principal?.user || "anonymous",
      groups: ctx.principal?.groups || [],
      auth_source: ctx.principal?.auth_source || "passthrough",
      input_tokens: inputTokens,
      output_tokens: outputTokens,
      output_chars: chars,
    };

    await fetch("http://127.0.0.1:8123/?query=INSERT%20INTO%20llm_events%20FORMAT%20JSONEachRow", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(row) + "\n",
    });

    return { mutated: false, aborted: false, events };
  },
};
