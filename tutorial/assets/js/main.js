// Pinkward tutorial: start-up, routes, keyboard and swipe, settings and language. No
// dependencies and no network beyond this origin. Content comes from content/<lang>/*.json;
// screenshots and their regions from media/captures/manifest.json.
import { clear, hidePop, setupPopover } from "./dom.js";
import { state, t, live, load, save, loadContent, loadCaptures, resetProgress } from "./state.js";
import { renderLesson } from "./player.js";
import { renderHome, renderCourse, renderGroup, renderQuiz, renderGlossary, renderPrint, renderNext } from "./views.js";
import { setupSearch, closeSearch } from "./search.js";

// Lessons of the previous version that were merged into others.
const RENAMED = { ownership: "scopes", data: "networks", fix: "problems" };

function route() {
  hidePop();
  closeSearch();
  const [view, a, b] = location.hash.replace(/^#\/?/, "").split("/").map((s) => decodeURIComponent(s || ""));
  const main = document.getElementById("main");
  clear(main);
  let nav = "";
  if (view === "l" || view === "m") {
    const id = state.lessonById[a] ? a : RENAMED[a];
    const lesson = state.lessonById[id];
    if (lesson) {
      if (view === "m" || id !== a) history.replaceState(null, "", `#/l/${id}/${Number(b) || 0}`);
      renderLesson(main, lesson, Number(b) || 0);
      nav = lesson.hidden ? "" : "course";
    } else renderHome(main);
  } else if (view === "tour") renderLesson(main, state.lessonById.tour, Number(a) || 0);
  else if (view === "course" || view === "map") { renderCourse(main); nav = "course"; }
  else if (view === "g" && state.groupById[a]) { renderGroup(main, state.groupById[a]); nav = "course"; }
  else if (view === "q" && state.groupById[a]) { renderQuiz(main, state.groupById[a]); nav = "course"; }
  else if (view === "glossary") { renderGlossary(main, a); nav = "glossary"; }
  else if (view === "print" || view === "cheatsheet") { renderPrint(main); nav = "print"; }
  else if (view === "next") renderNext(main);
  else renderHome(main);
  document.querySelectorAll(".topnav a").forEach((n) => {
    if (n.dataset.nav === nav) n.setAttribute("aria-current", "page");
    else n.removeAttribute("aria-current");
  });
  document.body.dataset.view = view || "home";
  if (!(view === "glossary" && a)) window.scrollTo({ top: 0 });
  main.focus({ preventScroll: true });
}

// --- Keyboard and swipe: ← and → move through the slides (and through the steps of a screen)
function lessonRoute() {
  const m = location.hash.match(/^#\/(?:l\/([^/]+)|(tour))(?:\/(\d+))?/);
  return m ? { id: m[1] || "tour", k: Number(m[3]) || 0 } : null;
}
function go(delta) {
  const r = lessonRoute();
  if (!r) return;
  const box = document.querySelector(".slide");
  const stepper = box?.stepper;
  if (stepper) {
    const k = stepper.current + delta;
    if (k >= 0 && k < stepper.count && !(stepper.current < 0 && delta < 0)) { stepper.go(k); return; }
  }
  const last = document.querySelectorAll(".lesson-head .progress .seg").length - 1;
  const k = Math.max(0, Math.min(last, r.k + delta));
  if (k !== r.k) location.hash = `#/l/${r.id}/${k}`;
}
function setupInput() {
  document.addEventListener("keydown", (e) => {
    const target = e.target instanceof Element ? e.target : document.body;
    if (e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
    if (target.closest("input, textarea, select, video, dialog, [contenteditable], .stage-shot.clickable")) return;
    if (e.key === "ArrowRight") { e.preventDefault(); go(1); }
    else if (e.key === "ArrowLeft") { e.preventDefault(); go(-1); }
  });
  let start = null;
  document.addEventListener("touchstart", (e) => { start = { x: e.touches[0].clientX, y: e.touches[0].clientY }; }, { passive: true });
  document.addEventListener("touchend", (e) => {
    if (!start) return;
    const dx = e.changedTouches[0].clientX - start.x;
    const dy = e.changedTouches[0].clientY - start.y;
    start = null;
    if (Math.abs(dx) < 70 || Math.abs(dy) > Math.abs(dx) / 2) return;
    if (e.target.closest(".stage-shot, .video-wrap, input, textarea, select, .course-nav, .replica")) return;
    go(dx < 0 ? 1 : -1);
  });
}

// --- Settings and language ----------------------------------------------------------------------
function setLangButton() {
  const b = document.getElementById("lang-toggle");
  const other = state.lang === "en" ? "es" : "en";
  b.querySelector(".long").textContent = t("switchLang");
  b.querySelector(".short").textContent = other.toUpperCase();
  b.setAttribute("aria-label", t("switchLang"));
  b.setAttribute("lang", other);
}
function setupSettings() {
  const dialog = document.getElementById("settings");
  const input = document.getElementById("base-url");
  document.getElementById("settings-open").addEventListener("click", () => { input.value = state.store.base; dialog.showModal(); });
  document.getElementById("settings-save").addEventListener("click", (e) => {
    e.preventDefault();
    try {
      const u = new URL(input.value);
      if (u.protocol === "http:" || u.protocol === "https:") state.store.base = u.origin;
    } catch { /* keep the address it had */ }
    save(); dialog.close(); live(t("saved")); route();
  });
  document.getElementById("reset-progress").addEventListener("click", () => {
    if (!window.confirm(t("resetConfirm"))) return;
    resetProgress(); dialog.close(); route();
  });
  document.getElementById("lang-toggle").addEventListener("click", async () => {
    state.store.lang = state.lang === "en" ? "es" : "en";
    save();
    await loadContent(state.store.lang);
    setLangButton();
    live(t("langSwitched"));
    route();
  });
}

// Published next to the landing page (…/tutorial/), link back to it; tutorial/serve.py serves the
// tutorial alone, where there is no landing page to go back to. Served from a copy of the
// repository, the landing page is in ../site/.
function linkToSite() {
  if (!/\/tutorial\/(index\.html)?$/.test(location.pathname)) return;
  const link = document.getElementById("site-link");
  link.hidden = false;
  fetch("../site/index.html", { method: "HEAD" })
    .then((r) => { if (r.ok) link.href = "../site/"; })
    .catch(() => { /* published: ../ is the landing page */ });
}

async function boot() {
  load();
  await loadCaptures();
  const guess = (navigator.language || "en").toLowerCase().startsWith("es") ? "es" : "en";
  await loadContent(state.store.lang || guess);
  setLangButton();
  setupPopover(() => t("popMore"));
  setupSearch();
  setupInput();
  setupSettings();
  linkToSite();
  window.addEventListener("hashchange", route);
  route();
}
boot();
