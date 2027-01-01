import { defineConfig } from "astro/config";

export default defineConfig({
  site: "https://weir.questionable.services",
  output: "static",
  build: {
    format: "directory",
  },
  markdown: {
    shikiConfig: {
      theme: "github-dark",
    },
  },
});
