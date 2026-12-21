// Shared state: content, progress on this browser, strings, and the screenshot helpers.
import { UI } from "./ui.js";
import { el, setGlossary } from "./dom.js";

const STORE_KEY = "pinkward-tutorial-v2";
const FRESH = () => ({
  seen: {}, lessons: {}, checks: {}, quiz: {}, badges: {}, last: "", path: "",
  base: "http://localhost:8765", lang: "",
});

export const state = {
  lang: "en", course: null, glossary: [], sims: {}, captures: {},
  lessonById: {}, groupById: {}, store: FRESH(),
};

export function load() {
  try { Object.assign(state.store, JSON.parse(localStorage.getItem(STORE_KEY) || "{}")); } catch { /* fresh start */ }
  try { localStorage.removeItem("pinkward-tutorial-v1"); } catch { /* private mode */ }
}
export function save() { try { localStorage.setItem(STORE_KEY, JSON.stringify(state.store)); } catch { /* private mode */ } }
export function resetProgress() {
  const { base, lang } = state.store;
  state.store = { ...FRESH(), base, lang };
  save();
}

export const t = (key, ...args) => {
  const v = UI[state.lang][key] ?? UI.en[key];
  return typeof v === "function" ? v(...args) : v;
};
export const live = (msg) => {
  const n = document.getElementById("live");
  n.textContent = "";
  setTimeout(() => { n.textContent = msg; }, 30);
};

async function fetchJson(path) {
  const r = await fetch(path, { cache: "no-cache" });
  if (!r.ok) throw new Error(path);
  return r.json();
}
export async function loadCaptures() {
  try { state.captures = await fetchJson("media/captures/manifest.json"); } catch { state.captures = {}; }
}
export async function loadContent(lang) {
  const get = (name) => fetchJson(`content/${lang}/${name}.json`).catch(() => fetchJson(`content/en/${name}.json`));
  const [course, glossary, sims] = await Promise.all([get("course"), get("glossary"), get("sims")]);
  Object.assign(state, { course, glossary, sims, lang });
  state.lessonById = Object.fromEntries(course.lessons.map((l) => [l.id, l]));
  state.groupById = Object.fromEntries(course.groups.map((g) => [g.id, g]));
  setGlossary(glossary);
  document.documentElement.lang = lang;
  document.querySelectorAll("[data-i18n]").forEach((n) => { n.textContent = t(n.dataset.i18n); });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((n) => { n.placeholder = t(n.dataset.i18nPlaceholder); });
  document.querySelectorAll("[data-i18n-label]").forEach((n) => { n.setAttribute("aria-label", t(n.dataset.i18nLabel)); });
  document.title = t("docTitle");
}

// --- The course -----------------------------------------------------------------------------
export const visibleLessons = () => state.course.lessons.filter((l) => !l.hidden);
export const lessonsOf = (groupId) => visibleLessons().filter((l) => l.group === groupId);
export const isDone = (id) => Boolean(state.store.lessons[id]);
export const groupOf = (lesson) => state.groupById[lesson.group];
export const pathOf = (id) => state.course.paths.find((p) => p.id === id);
export const minutesOf = (ids) => ids.reduce((sum, id) => sum + (state.lessonById[id]?.minutes || 0), 0);
export const tone = (group) => `g-${group?.tone || "neutral"}`;
export const quizTotal = (groupId) => lessonsOf(groupId).filter((l) => l.quiz).length;
export const passMark = (total) => Math.ceil((total * 2) / 3);

// Slides of a lesson as the player shows them: tour references resolved, the video after the
// first slide, then "your turn" and the quick check.
export function slidesOf(lesson) {
  const list = [];
  lesson.slides.forEach((s, i) => {
    if (s.ref) {
      const [lid, sid] = s.ref.split("/");
      const src = state.lessonById[lid]?.slides.find((x) => x.id === sid);
      if (src) list.push({ ...src, key: `${lid}/${sid}`, from: lid });
    } else list.push({ ...s, key: `${lesson.id}/${s.id}` });
    if (i === 0 && lesson.video) list.push({ type: "video", video: lesson.video, key: `${lesson.id}/video`, title: t("watch") });
  });
  if (lesson.try) list.push({ type: "try", key: `${lesson.id}/try`, title: t("tryIt") });
  if (lesson.quiz) list.push({ type: "check", key: `${lesson.id}/check`, title: t("check") });
  return list;
}

// The lesson after this one: the next of the chosen path when it is on it, else course order.
export function nextLesson(lesson) {
  const path = pathOf(state.store.path);
  const order = path && path.lessons.includes(lesson.id) && path.id !== "tour" ? path.lessons : visibleLessons().map((l) => l.id);
  const k = order.indexOf(lesson.id);
  const id = k >= 0 ? order[k + 1] : null;
  return id ? state.lessonById[id] : null;
}
export function firstOpen(ids) {
  const id = ids.find((x) => !isDone(x)) || ids[0];
  return state.lessonById[id];
}

// --- Screenshots and their marked regions (percent of its own size) ---------------------------
export const rectOf = (capture, mark) => state.captures[capture]?.marks?.[mark];
export function shot(name, alt, eager = false) {
  // A few screenshots are taller than the usual 1440 x 900: the frame takes the size of each one.
  const { width = 1440, height = 900 } = state.captures[name] || {};
  const wrap = el("div", { class: "stage-shot" });
  wrap.style.setProperty("aspect-ratio", `${width} / ${height}`);
  wrap.append(el("img", {
    src: `media/captures/${name}.jpg`, alt, width, height,
    loading: eager ? "eager" : "lazy", decoding: "async",
  }));
  return wrap;
}
export function place(node, rect, pad = 0.7) {
  const [x, y, w, h] = rect;
  node.style.setProperty("left", `${Math.max(0, x - pad)}%`);
  node.style.setProperty("top", `${Math.max(0, y - pad * 1.6)}%`);
  node.style.setProperty("width", `${Math.min(100, w + 2 * pad)}%`);
  node.style.setProperty("height", `${Math.min(100, h + 3.2 * pad)}%`);
}
export const reducedMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;
