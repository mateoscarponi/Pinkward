// Every address of the site in one place: pages, the tutorial and the repository.
import { execFileSync } from "node:child_process";

const base = import.meta.env.BASE_URL.replace(/\/?$/, "/");

/** A page of this site, wherever it is published. */
export const page = (path = "/") => base + path.replace(/^\//, "");

/** The tutorial, published next to the pages (see serve.py and the Pages workflow). */
export const TUTORIAL = page("/tutorial/");

// The repository's address is never written in the code: the workflow gives it, and on a
// computer it is read from the copy's own remote. A fork's site links to the fork.
function repositoryUrl(): string {
  const given = process.env.REPOSITORY_URL;
  if (given) return given.replace(/\/$/, "");
  try {
    const remote = execFileSync("git", ["remote", "get-url", "origin"], { encoding: "utf8" }).trim();
    const match = /github\.com[:/]([\w.-]+\/[\w.-]+?)(?:\.git)?$/.exec(remote);
    if (match) return `https://github.com/${match[1]}`;
  } catch {
    // Not a git copy (a downloaded archive).
  }
  return "";
}

export const REPO_URL = repositoryUrl();

/** A file or folder of the repository, or the repository itself. */
export function repo(path = ""): string {
  if (!REPO_URL) return page("/contribute/");
  if (!path) return REPO_URL;
  if (path.startsWith("@")) return `${REPO_URL}/${path.slice(1)}`;
  return `${REPO_URL}/${path.endsWith("/") ? "tree" : "blob"}/main/${path.replace(/\/$/, "")}`;
}
