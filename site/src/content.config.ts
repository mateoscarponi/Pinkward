// The project's own documents, read from the repository: one source, two places to read it.
import { defineCollection } from "astro:content";
import { glob } from "astro/loaders";

const docs = defineCollection({
  loader: glob({
    base: "..",
    pattern: [
      "docs/*.md", "docs/adr/*.md", "docs/guides/*.md",
      "ETHICS.md", "SECURITY.md", "ACCESSIBILITY.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md", "CHANGELOG.md",
    ],
    generateId: ({ entry }) => entry.replace(/\.md$/, "").replace(/^docs\//, "").replaceAll("_", "-").toLowerCase(),
  }),
});

export const collections = { docs };
