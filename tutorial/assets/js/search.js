// Search across modules, lessons, slides and the glossary, in the current language. All local.
import { el, clear, plain, slug } from "./dom.js";
import { state, t, visibleLessons, slidesOf } from "./state.js";

const STOP = new Set(("a an the of to do does i how what is are in on for my can it me " +
  "como cómo que qué el la los las un una de del en mi es son para por y o lo se").split(" "));
const norm = (s) => plain(s).toLowerCase().normalize("NFD").replace(/[̀-ͯ]/g, "");
// A light stem, so "acepto" finds "aceptar" and "accepted" finds "accept".
const stem = (w) => (w.length >= 8 ? w.slice(0, -2) : w.length >= 6 ? w.slice(0, -1) : w);

let cache = { lang: "", items: [] };
function slideText(s, lesson) {
  const parts = [
    s.title, s.lead, s.idea, s.like, s.touch, s.after, s.mistake, s.tip, s.warn, ...(s.body || []), ...(s.more || []),
    ...(s.steps || []).flatMap((x) => [x.title, x.text]), ...(s.hotspots || []).flatMap((x) => [x.title, x.text]),
    ...(s.points || []).flatMap((x) => [x.label, x.text]), ...(s.options || []).flatMap((x) => [x.title, x.text, x.when]),
    ...(s.cases || []).flatMap((x) => [x.if, x.then]),
  ];
  if (s.type === "try") parts.push(lesson.try.task);
  if (s.type === "sim") parts.push(state.sims[s.sim]?.title, state.sims[s.sim]?.intro);
  return parts.filter(Boolean).join(" ");
}
function index() {
  if (cache.lang === state.lang) return cache.items;
  const items = [];
  state.course.groups.forEach((g) => items.push({ href: `#/g/${g.id}`, title: g.title, where: t("moduleWord"), text: `${g.title} ${g.summary}`, weight: 3 }));
  visibleLessons().forEach((l) => {
    const g = state.groupById[l.group];
    items.push({ href: `#/l/${l.id}`, title: l.title, where: `${t("lessonWord")} · ${g.title}`, text: `${l.title} ${l.short} ${l.summary} ${l.screen || ""}`, weight: 3 });
    slidesOf(l).forEach((s, k) => {
      if (s.from || s.type === "check" || s.type === "video") return;
      items.push({ href: `#/l/${l.id}/${k}`, title: s.title, where: l.title, text: slideText(s, l), weight: 1 });
    });
  });
  state.glossary.forEach((g) => items.push({
    href: `#/glossary/${slug(g.term)}`, title: g.term, where: t("inGlossary"), text: `${g.term} ${(g.aliases || []).join(" ")} ${g.def}`, weight: 2,
  }));
  items.forEach((it) => { it.ntext = norm(it.text); it.ntitle = norm(it.title); });
  cache = { lang: state.lang, items };
  return items;
}

export function search(q) {
  const words = norm(q).split(/[^a-z0-9.]+/).filter((w) => w.length > 1 && !STOP.has(w)).map(stem);
  if (!words.length) return [];
  return index().map((it) => {
    let score = 0;
    let hits = 0;
    words.forEach((w) => {
      if (it.ntitle.includes(w)) { score += 3 * it.weight; hits += 1; } else if (it.ntext.includes(w)) { score += it.weight; hits += 1; }
    });
    return { ...it, score: hits === words.length ? score * 2 : hits ? score : 0 };
  }).filter((r) => r.score > 0).sort((a, b) => b.score - a.score).slice(0, 8);
}

let close = () => {};
export const closeSearch = () => close();

export function setupSearch() {
  const input = document.getElementById("search-input");
  const box = document.getElementById("search-results");
  const form = document.getElementById("search-form");
  let active = -1;
  close = () => { box.hidden = true; input.setAttribute("aria-expanded", "false"); };
  const show = () => {
    clear(box);
    const q = input.value.trim();
    if (!q) { close(); return; }
    const results = search(q);
    if (!results.length) box.append(el("p", { class: "none" }, t("noResults")));
    results.forEach((r, k) => box.append(el("a", { href: r.href, role: "option", id: `result-${k}`, "aria-selected": "false" }, [
      el("span", { class: "r-title" }, r.title), el("span", { class: "where" }, r.where),
    ])));
    box.hidden = false;
    input.setAttribute("aria-expanded", "true");
    active = -1;
  };
  input.addEventListener("input", show);
  input.addEventListener("keydown", (e) => {
    const links = [...box.querySelectorAll("a")];
    if ((e.key === "ArrowDown" || e.key === "ArrowUp") && links.length) {
      e.preventDefault();
      active = (active + (e.key === "ArrowDown" ? 1 : -1) + links.length) % links.length;
      links.forEach((l, k) => l.setAttribute("aria-selected", String(k === active)));
      input.setAttribute("aria-activedescendant", links[active].id);
    } else if (e.key === "Escape") { close(); }
  });
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const pick = box.querySelectorAll("a")[Math.max(active, 0)];
    if (pick) { location.hash = pick.getAttribute("href"); close(); input.value = ""; input.blur(); }
  });
  box.addEventListener("click", (e) => { if (e.target.closest("a")) { close(); input.value = ""; } });
  document.addEventListener("click", (e) => { if (!form.contains(e.target)) close(); });
}
