// Facts about the code, counted when the site is built, so the pages cannot drift from it.
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

export const ROOT = resolve(process.cwd(), "..");
const read = (path: string) => readFileSync(join(ROOT, path), "utf8");
const list = (path: string, end: string) => readdirSync(join(ROOT, path)).filter((name) => name.endsWith(end));

export const version = /^version = "([^"]+)"/m.exec(read("pyproject.toml"))![1];
export const decisions = list("docs/adr", ".md").filter((name) => /^\d{4}-/.test(name)).length;
export const testFiles = list("tests", ".py").filter((name) => name.startsWith("test_"));
export const tests = testFiles
  .map((name) => (read(`tests/${name}`).match(/^\s*(?:async )?def test_/gm) || []).length)
  .reduce((sum, n) => sum + n, 0);
export const lessons = JSON.parse(read("tutorial/content/en/course.json")).groups
  .reduce((sum: number, group: { lessons: string[] }) => sum + group.lessons.length, 0);
export const number = (n: number) => n.toLocaleString("en-US");
