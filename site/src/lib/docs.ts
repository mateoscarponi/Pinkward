// The repository's documents, turned into pages: links between them stay on the site, and links to
// any other file go to the repository. Drawings that only GitHub can render become a link.
import { posix } from "node:path";
import { getCollection, type CollectionEntry } from "astro:content";
import { page, repo } from "./links";

type Doc = CollectionEntry<"docs">;

const ATTRIBUTE = /<a href="([^"]*)"/g;
const plain = (html: string) =>
  html.replace(/<[^>]+>/g, "").replaceAll("&amp;", "&").replaceAll("&quot;", '"').replaceAll("&#39;", "'").trim();

/** The file's path from the root of the repository. */
export const source = (doc: Doc) => posix.normalize(posix.join("site", (doc.filePath ?? "").replaceAll("\\", "/")));

export const docs = await getCollection("docs");
const known = new Map(docs.map((doc) => [source(doc), page(`/docs/${doc.id}/`)]));

function target(href: string, from: string): string {
  if (/^(https?:|mailto:|#)/.test(href)) return href;
  const [path, hash] = href.split("#");
  const file = posix.normalize(posix.join(posix.dirname(from), path));
  const found = known.get(file);
  if (found) return found + (hash ? `#${hash}` : "");
  return repo(path.endsWith("/") ? `${file.replace(/\/$/, "")}/` : file);
}

export function render(doc: Doc) {
  const from = source(doc);
  const html = doc.rendered?.html ?? "";
  const title = plain(/<h1[^>]*>([\s\S]*?)<\/h1>/.exec(html)?.[1] ?? doc.id);
  const body = html
    .replace(/<h1[^>]*>[\s\S]*?<\/h1>/, "")
    .replace(/<pre[^>]*><code class="language-mermaid">[\s\S]*?<\/code><\/pre>/g,
      `<p class="doc-drawing"><a href="${repo(from)}">See this drawing on GitHub</a></p>`)
    .replace(ATTRIBUTE, (_all, href) => {
      const to = target(href, from);
      return to.startsWith("http") ? `<a href="${to}" rel="noopener noreferrer"` : `<a href="${to}"`;
    })
    .replaceAll("<table>", '<div class="doc-table" tabindex="0"><table>')
    .replaceAll("</table>", "</table></div>");
  const headings = [...body.matchAll(/<h2 id="([^"]+)"[^>]*>([\s\S]*?)<\/h2>/g)].map(([, id, text]) => ({ id, text: plain(text) }));
  return { title, body, headings, from };
}
