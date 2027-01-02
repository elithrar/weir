import { defineConfig } from "cf/config";

// Cloudflare Workers Static Assets configuration for weir-docs.
export default defineConfig({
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
});
