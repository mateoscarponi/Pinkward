// The Pinkward project site: static pages, no framework in the browser and no trackers.
// SITE_BASE is the folder the pages are published in ("/" here, "/<repository>/" on GitHub Pages).
import { defineConfig } from "astro/config";

export default defineConfig({
  base: process.env.SITE_BASE || "/",
  trailingSlash: "always",
  // A strict Content-Security-Policy: styles and scripts are always files, never inline.
  build: { inlineStylesheets: "never", format: "directory" },
  vite: { build: { assetsInlineLimit: 0 } },
  markdown: { syntaxHighlight: false },
  devToolbar: { enabled: false },
});
