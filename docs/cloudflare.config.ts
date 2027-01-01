// Cloudflare Workers Static Assets configuration for weir-docs.
// Uses `cf` CLI conventions matching elithrar/oscilloscope.
export default {
  worker: {
    name: "weir-docs",
    compatibilityDate: "2027-01-01",
    domains: ["weir.questionable.services"],
    workersDev: false,
    previewUrls: true,
    observability: {
      enabled: true,
      traces: { enabled: true },
    },
  },
};
