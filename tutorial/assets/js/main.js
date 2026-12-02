// Learn Breakwater: router, views and the module player. No dependencies, no network beyond this
// origin. Content comes from content/<lang>/*.json; screenshots and their regions from
// media/captures/manifest.json.
import { UI } from "./ui.js";
import { renderSim } from "./sims.js";
import { el, rich, clear, setGlossary, hidePop, slug } from "./dom.js";

const STORE_KEY = "breakwater-tutorial-v1";
const state = {
  lang: "en", course: null, glossary: [], sims: {}, captures: {}, byId: {},
  store: { seen: {}, quiz: {}, completed: {}, last: "", base: "http://localhost:8765", lang: "en" },
};

function load() {
  try { Object.assign(state.store, JSON.parse(localStorage.getItem(STORE_KEY) || "{}")); } catch { /* fresh start */ }
}
function save() { try { localStorage.setItem(STORE_KEY, JSON.stringify(state.store)); } catch { /* private mode */ } }
const t = (key, ...args) => { const v = UI[state.lang][key] ?? UI.en[key]; return typeof v === "function" ? v(...args) : v; };
const live = (msg) => { const n = document.getElementById("live"); n.textContent = ""; setTimeout(() => { n.textContent = msg; }, 30); };

async function fetchJson(path) { const r = await fetch(path, { cache: "no-cache" }); if (!r.ok) throw new Error(path); return r.json(); }
async function loadContent(lang) {
  const get = (name) => fetchJson(`content/${lang}/${name}.json`).catch(() => fetchJson(`content/en/${name}.json`));
  const [course, glossary, sims] = await Promise.all([get("course"), get("glossary"), get("sims")]);
  state.course = course; state.glossary = glossary; state.sims = sims; state.lang = lang;
  state.byId = Object.fromEntries(course.modules.map((m) => [m.id, m]));
  setGlossary(glossary);
  document.documentElement.lang = lang;
  document.querySelectorAll("[data-i18n]").forEach((n) => { n.textContent = t(n.dataset.i18n); });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((n) => { n.placeholder = t(n.dataset.i18nPlaceholder); });
  document.title = lang === "es" ? "Aprender Breakwater" : "Learn Breakwater";
}

// --- Slides of a module: inserted video, resolved tour references, quiz at the end ------------
function slidesOf(mod) {
  const list = [];
  mod.slides.forEach((s, i) => {
    if (s.ref) {
      const [mid, sid] = s.ref.split("/");
      const src = state.byId[mid]?.slides.find((x) => x.id === sid);
      if (src) list.push({ ...src, key: `${mid}/${sid}`, from: mid });
    } else list.push({ ...s, key: `${mod.id}/${s.id}` });
    if (i === 0 && mod.video) list.push({ type: "video", video: mod.video, key: `${mod.id}/video`, title: t("watch", mod.title) });
  });
  list.push({ type: "quiz", key: `${mod.id}/quiz`, title: t("quiz") });
  return list;
}
const visibleModules = () => state.course.modules.filter((m) => !m.hidden);
const moduleDone = (id) => Boolean(state.store.completed[id]);

// --- Router ----------------------------------------------------------------------------------
function route() {
  hidePop();
  const results = document.getElementById("search-results");
  if (results) { results.hidden = true; document.getElementById("search-input").value = ""; }
  const hash = location.hash.replace(/^#\/?/, "");
  const [view, a, b] = hash.split("/");
  const main = document.getElementById("main");
  clear(main);
  document.querySelectorAll(".topnav a").forEach((n) => n.removeAttribute("aria-current"));
  const nav = document.querySelector(`.topnav a[href="#/${view}"]`);
  if (nav) nav.setAttribute("aria-current", "page");
  if (view === "m" && state.byId[a]) { renderModule(main, state.byId[a], Number(b) || 0); }
  else if (view === "map") renderMap(main);
  else if (view === "glossary") renderGlossary(main, decodeURIComponent(a || ""));
  else if (view === "cheatsheet") renderCheat(main);
  else if (view === "next") renderNext(main);
  else renderHome(main);
  if (view === "m") { state.store.last = location.hash; save(); }
  window.scrollTo({ top: 0 });
  main.focus({ preventScroll: true });
}

// --- Home -----------------------------------------------------------------------------------
function ring(fraction) {
  const c = 2 * Math.PI * 18;
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 46 46"); svg.setAttribute("class", "ring"); svg.setAttribute("aria-hidden", "true");
  svg.innerHTML = `<circle class="track" cx="23" cy="23" r="18"/><circle class="value" cx="23" cy="23" r="18" stroke-dasharray="${c}" stroke-dashoffset="${c * (1 - fraction)}"/>`;
  return svg;
}
function shot(name, alt) {
  const wrap = el("div", { class: "stage-shot" });
  wrap.append(el("img", { src: `media/captures/${name}.jpg`, alt, width: 1440, height: 900, loading: "lazy", decoding: "async" }));
  return wrap;
}
function renderHome(main) {
  const mods = visibleModules();
  const done = mods.filter((m) => moduleDone(m.id)).length;
  const hero = el("section", { class: "hero" });
  const left = el("div", {}, [
    el("p", { class: "eyebrow" }, t("heroEyebrow")), el("h1", {}, t("heroTitle")), el("p", { class: "lead" }, t("heroLead")),
  ]);
  const actions = el("div", { class: "hero-actions" }, [el("a", { class: "button", href: "#/m/tour/0" }, t("start")), el("a", { class: "button ghost", href: "#/m/welcome/0" }, t("fullCourse"))]);
  if (state.store.last) actions.append(el("a", { class: "button ghost", href: state.store.last }, t("resume")));
  left.append(actions);
  const summary = el("div", { class: "progress-summary" }, [ring(done / mods.length), el("span", {}, t("progressOf", done, mods.length))]);
  left.append(summary);
  const win = el("div", { class: "window" }, [el("div", { class: "window-bar" }, [el("i"), el("i"), el("i"), el("span", {}, "localhost:8765 / Saltmarsh Logistics (training)")])]);
  const s = shot("overview", "The overview of Saltmarsh Logistics in Breakwater: sidebar, five tiles and the Fix first table.");
  s.classList.add("hero-shot");
  win.append(s);
  spotlightLoop(s, "overview", ["tiles", "fixfirst", "sidebar", "actas"]);
  hero.append(left, win);
  main.append(hero);

  main.append(el("div", { class: "section-head" }, [el("h2", {}, t("paths"))]));
  const paths = el("div", { class: "paths" });
  state.course.paths.forEach((p) => {
    const finished = p.modules.filter((id) => moduleDone(id)).length;
    const bar = el("span", { class: "bar" }, [el("i")]);
    bar.firstChild.style.setProperty("--w", `${Math.round((100 * finished) / p.modules.length)}%`);
    paths.append(el("a", { class: "card path", href: `#/m/${p.modules[0]}/0` }, [
      el("span", { class: "meta" }, `${t("minutes", p.minutes)} · ${p.modules.length === 1 ? "8 slides" : `${p.modules.length} ${state.lang === "es" ? "módulos" : "modules"}`}`),
      el("h3", {}, p.title), el("p", {}, p.text), bar,
    ]));
  });
  main.append(paths);

  main.append(el("div", { class: "section-head" }, [el("h2", {}, t("allModules")), el("a", { href: "#/map" }, t("map"))]));
  const grid = el("div", { class: "modules" });
  mods.forEach((m, i) => {
    grid.append(el("a", { class: `card module-card${moduleDone(m.id) ? " done" : ""}`, href: `#/m/${m.id}/0` }, [
      el("span", { class: "num" }, String(i + 1)), el("span", {}, [el("h3", {}, m.title), el("p", {}, m.summary)]),
    ]));
  });
  main.append(grid);

  main.append(el("div", { class: "section-head" }, [el("h2", {}, t("badges"))]));
  const badges = el("div", { class: "badges" });
  mods.forEach((m) => {
    const b = el("span", { class: `badge${moduleDone(m.id) ? " earned" : ""}`, title: moduleDone(m.id) ? t("earned") : t("locked") });
    b.innerHTML = `<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1l2 4.2 4.6.6-3.3 3.2.8 4.6L8 11.4 3.9 13.6l.8-4.6L1.4 5.8 6 5.2z" fill="currentColor"/></svg>`;
    b.append(m.short);
    badges.append(b);
  });
  main.append(badges);
}

// --- Journey map ----------------------------------------------------------------------------
function renderMap(main) {
  main.append(el("p", { class: "eyebrow" }, t("stage")), el("h1", {}, t("map")), el("p", { class: "muted" }, t("mapLead")));
  const map = el("div", { class: "map", role: "list" });
  state.course.stages.forEach((st) => {
    const col = el("div", { class: "stage", role: "listitem" }, [el("h3", {}, st.title)]);
    st.modules.forEach((id) => {
      const m = state.byId[id];
      const n = visibleModules().indexOf(m) + 1;
      col.append(el("a", { class: `node${moduleDone(id) ? " done" : ""}`, href: `#/m/${id}/0` }, [`${n}. ${m.title}`, el("small", {}, t("minutes", m.minutes))]));
    });
    map.append(col);
  });
  main.append(map, el("p", {}, [el("a", { class: "button", href: "#/m/welcome/0" }, t("fullCourse"))]));
}

// --- Module player --------------------------------------------------------------------------
function renderModule(main, mod, index) {
  const slides = slidesOf(mod);
  const i = Math.max(0, Math.min(index, slides.length));
  const n = visibleModules().indexOf(mod) + 1;
  const head = el("div", { class: "player-head" }, [
    el("div", {}, [el("p", { class: "crumbs" }, [el("a", { href: "#/" }, "Breakwater"), " / ", n ? `${t("module")} ${n}` : mod.title]), el("h1", {}, mod.title)]),
  ]);
  main.append(head);
  const bar = el("div", { class: "progress", role: "group", "aria-label": mod.title });
  slides.forEach((s, k) => {
    const b = el("button", { type: "button", "aria-label": `${k + 1}. ${s.title || ""}` });
    if (k === i) b.setAttribute("aria-current", "step");
    else if (state.store.seen[s.key]) b.classList.add("seen");
    b.addEventListener("click", () => { location.hash = `#/m/${mod.id}/${k}`; });
    bar.append(b);
  });
  main.append(bar);

  const box = el("div", { class: "slide" });
  if (i >= slides.length) renderComplete(box, mod);
  else {
    const slide = slides[i];
    state.store.seen[slide.key] = true; save();
    const fn = { text: textSlide, spotlight: spotlightSlide, hotspots: hotspotSlide, compare: compareSlide, video: videoSlide, sim: simSlide, quiz: quizSlide }[slide.type];
    fn(box, slide, mod);
    live(`${i + 1} / ${slides.length}: ${slide.title || ""}`);
  }
  main.append(box);

  if (mod.try && i < slides.length) {
    const url = state.store.base.replace(/\/$/, "") + mod.try.path;
    main.append(el("div", { class: "try" }, [
      el("p", {}, [el("b", {}, `${t("tryIt")}. `), mod.try.task]),
      el("a", { class: "button ghost", href: url, target: "_blank", rel: "noopener noreferrer" }, `${t("openApp")} ↗`),
    ]));
  }
  if (i < slides.length) {
    const prev = el("a", { class: "button ghost", href: `#/m/${mod.id}/${Math.max(0, i - 1)}` }, `← ${t("previous")}`);
    if (i === 0) prev.setAttribute("aria-disabled", "true");
    const nextBtn = el("a", { class: "button", href: `#/m/${mod.id}/${i + 1}`, id: "next-slide" }, `${t("next")} →`);
    main.append(el("div", { class: "player-foot" }, [prev, el("span", { class: "kbd-hint" }, [el("kbd", {}, "←"), " ", el("kbd", {}, "→"), ` ${t("keyboard")}`]), nextBtn]));
  }
}

function header(box, slide) {
  if (slide.objective) box.append(el("p", { class: "objective" }, [el("b", {}, t("objective")), slide.objective]));
  box.append(el("h2", {}, slide.title));
}
function notes(slide) {
  const aside = el("div", { class: "aside" });
  const add = (cls, key, text) => { if (text) aside.append(el("div", { class: `note ${cls}` }, [el("h3", {}, t(key)), el("p", {}, rich(text))])); };
  add("analogy", "analogy", slide.analogy);
  add("do", "action", slide.action);
  add("do", "result", slide.result);
  add("mistake", "mistake", slide.mistake);
  return aside;
}
function body(slide) { return el("div", { class: "body" }, (slide.body || []).map((p) => el("p", {}, rich(p)))); }

function textSlide(box, slide) {
  const left = el("div"); header(left, slide); left.append(body(slide));
  box.append(el("div", { class: "slide-grid text-only" }, [left, notes(slide)]));
}

function place(node, rect, pad = 0.7) {
  const [x, y, w, h] = rect;
  node.style.setProperty("left", `${Math.max(0, x - pad)}%`);
  node.style.setProperty("top", `${Math.max(0, y - pad * 1.6)}%`);
  node.style.setProperty("width", `${Math.min(100, w + 2 * pad)}%`);
  node.style.setProperty("height", `${Math.min(100, h + 3.2 * pad)}%`);
}
function rectOf(capture, mark) { return state.captures[capture]?.marks?.[mark]; }

function spotlightSlide(box, slide) {
  const left = el("div"); header(left, slide); if (slide.body) left.append(body(slide));
  const stage = shot(slide.capture, `Breakwater screen: ${slide.title}`);
  const hole = el("div", { class: "hole", "aria-hidden": "true" });
  const marker = el("span", { class: "marker", "aria-hidden": "true" }, "1");
  const arrow = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  arrow.setAttribute("class", "arrow"); arrow.setAttribute("viewBox", "0 0 64 64"); arrow.setAttribute("aria-hidden", "true");
  arrow.innerHTML = '<path d="M58 58 C 40 56, 22 44, 10 12"/><path d="M4 22 L10 10 L20 18"/>';
  stage.append(hole, marker, arrow);
  left.append(stage);
  const list = el("ol", { class: "steps" });
  const select = (k) => {
    const step = slide.steps[k];
    const r = rectOf(slide.capture, step.mark) || [0, 0, 100, 100];
    place(hole, r);
    marker.textContent = String(k + 1);
    marker.style.setProperty("left", `${r[0]}%`); marker.style.setProperty("top", `${r[1]}%`);
    const ax = Math.min(r[0] + r[2] - 1, 94), ay = Math.min(r[1] + r[3] - 2, 90);
    arrow.style.setProperty("left", `${ax}%`); arrow.style.setProperty("top", `${ay}%`);
    arrow.querySelectorAll("path").forEach((p) => { p.style.setProperty("animation", "none"); p.getBoundingClientRect(); p.style.removeProperty("animation"); });
    list.querySelectorAll("button").forEach((b, j) => b.setAttribute("aria-current", String(j === k)));
    if (box.stepper) box.stepper.current = k;
    live(`${k + 1}. ${step.title}`);
  };
  slide.steps.forEach((s, k) => {
    const b = el("button", { type: "button" }, [el("span", { class: "num" }, String(k + 1)), el("span", {}, [el("b", {}, s.title), el("span", { class: "text" }, rich(s.text))])]);
    b.addEventListener("click", () => select(k));
    list.append(el("li", {}, [b]));
  });
  const right = el("div", { class: "aside" }, [list]);
  right.append(...notes(slide).children);
  box.append(el("div", { class: "slide-grid" }, [left, right]));
  requestAnimationFrame(() => select(0));
  box.dataset.steps = String(slide.steps.length);
  box.stepper = { count: slide.steps.length, current: 0, go(k) { select(k); } };
}

function hotspotSlide(box, slide) {
  const left = el("div"); header(left, slide); if (slide.body) left.append(body(slide));
  const stage = shot(slide.capture, `Breakwater screen: ${slide.title}`);
  const card = el("div", { class: "card hotspot-card", "aria-live": "polite" }, [el("p", { class: "muted" }, state.lang === "es" ? "Tocá un punto de la captura." : "Tap a pulsing dot on the screenshot.")]);
  slide.hotspots.forEach((h, k) => {
    const r = rectOf(slide.capture, h.mark);
    if (!r) return;
    const dot = el("button", { type: "button", class: "hotspot", "aria-expanded": "false", "aria-label": h.title }, String(k + 1));
    dot.style.setProperty("left", `${r[0] + Math.min(r[2] / 2, 6)}%`);
    dot.style.setProperty("top", `${r[1] + Math.min(r[3] / 2, 5)}%`);
    dot.addEventListener("click", () => {
      stage.querySelectorAll(".hotspot").forEach((d) => d.setAttribute("aria-expanded", "false"));
      dot.setAttribute("aria-expanded", "true");
      clear(card);
      card.append(el("h3", {}, `${k + 1}. ${h.title}`), el("p", {}, rich(h.text)), el("p", { class: "next" }, [el("b", {}, state.lang === "es" ? "Qué pasa después: " : "What happens next: "), rich(h.next)]));
    });
    stage.append(dot);
  });
  left.append(stage);
  const right = el("div", { class: "aside" }, [card]);
  right.append(...notes(slide).children);
  box.append(el("div", { class: "slide-grid" }, [left, right]));
}

function compareSlide(box, slide) {
  header(box, slide);
  if (slide.body) box.append(body(slide));
  const grid = el("div", { class: "compare" });
  const labels = state.lang === "es" ? ["A favor", "Riesgos", "Cuándo conviene"] : ["Strengths", "Risks", "When to choose it"];
  slide.options.forEach((o) => {
    grid.append(el("article", { class: "card option" }, [
      el("h3", {}, o.title),
      el("dl", {}, [
        el("div", { class: "good" }, [el("dt", {}, labels[0]), el("dd", {}, rich(o.good))]),
        el("div", { class: "risk" }, [el("dt", {}, labels[1]), el("dd", {}, rich(o.risk))]),
        el("div", { class: "when" }, [el("dt", {}, labels[2]), el("dd", {}, rich(o.when))]),
      ]),
    ]));
  });
  box.append(grid);
  const n = notes(slide); n.classList.add("compare"); box.append(el("div", { class: "aside" }, [n]));
}

// --- Video ------------------------------------------------------------------------------------
function parseVtt(text) {
  const cues = [];
  const toSec = (s) => s.split(":").reduce((a, v) => a * 60 + parseFloat(v), 0);
  text.replace(/\r/g, "").split("\n\n").forEach((block) => {
    const lines = block.trim().split("\n");
    const k = lines.findIndex((l) => l.includes("-->"));
    if (k < 0) return;
    const [a, b] = lines[k].split("-->").map((s) => toSec(s.trim().split(" ")[0]));
    cues.push({ start: a, end: b, text: lines.slice(k + 1).join(" ") });
  });
  return cues;
}
const fmt = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;

function videoSlide(box, slide) {
  const id = slide.video;
  box.append(el("p", { class: "objective" }, [el("b", {}, "▶"), state.lang === "es" ? "Video corto, con subtítulos y capítulos" : "Short video, with captions and chapters"]), el("h2", {}, slide.title));
  const base = `content/captions/${id}`;
  const lang = state.lang;
  const wrap = el("div", { class: "video" });
  const left = el("div");
  const video = el("video", { controls: "", preload: "metadata", playsinline: "", poster: `media/video/${id}.jpg` });
  video.append(el("source", { src: `media/video/${id}.webm`, type: "video/webm" }));
  const track = el("track", { kind: "captions", src: `${base}.${lang}.vtt`, srclang: lang, label: lang === "es" ? "Español" : "English", default: "" });
  video.append(track);
  video.append(el("track", { kind: "chapters", src: `${base}.chapters.${lang}.vtt`, srclang: lang, label: t("chapters") }));
  const missing = el("div", { class: "missing-video" }, [el("p", {}, t("missingVideo"))]);
  video.addEventListener("error", () => video.replaceWith(missing), true);
  video.querySelector("source").addEventListener("error", () => video.replaceWith(missing));
  left.append(video);
  const speed = el("select", { "aria-label": t("speed") }, ["0.75", "1", "1.25", "1.5", "2"].map((v) => el("option", { value: v, ...(v === "1" ? { selected: "" } : {}) }, `${v}×`)));
  speed.addEventListener("change", () => { video.playbackRate = Number(speed.value); });
  left.append(el("div", { class: "video-tools" }, [el("label", {}, [`${t("speed")} `, speed]), el("span", { class: "muted" }, t("captions"))]));
  const right = el("div");
  const chapters = el("ol", { class: "chapters" });
  const transcript = el("div", { class: "transcript", tabindex: "0", "aria-label": t("transcript") });
  right.append(el("h3", {}, t("chapters")), chapters, el("h3", {}, t("transcript")), transcript,
    el("p", {}, [el("a", { href: `${base}.${lang}.txt`, download: `breakwater-${id}-${lang}.txt` }, `${t("download")} ↓`)]));
  wrap.append(left, right);
  box.append(wrap);
  video.textTracks.addEventListener?.("addtrack", () => {});
  track.addEventListener("load", () => { track.track.mode = "showing"; });
  fetch(`${base}.chapters.${lang}.vtt`).then((r) => (r.ok ? r.text() : "")).then((txt) => {
    parseVtt(txt).forEach((c) => {
      const b = el("button", { type: "button" }, [el("time", {}, fmt(c.start)), c.text]);
      b.addEventListener("click", () => { video.currentTime = c.start + 0.05; video.play().catch(() => {}); });
      chapters.append(el("li", {}, [b]));
    });
  });
  fetch(`${base}.${lang}.vtt`).then((r) => (r.ok ? r.text() : "")).then((txt) => {
    const cues = parseVtt(txt);
    const ps = cues.map((c) => { const p = el("p", {}, c.text); p.addEventListener("click", () => { video.currentTime = c.start + 0.05; }); transcript.append(p); return p; });
    video.addEventListener("timeupdate", () => {
      const now = video.currentTime;
      cues.forEach((c, k) => ps[k].classList.toggle("now", now >= c.start && now < c.end));
      chapters.querySelectorAll("button").forEach((b) => b.removeAttribute("aria-current"));
    });
  });
}

// --- Simulation and quiz ----------------------------------------------------------------------
function simSlide(box, slide) {
  header(box, slide);
  const sim = state.sims[slide.sim];
  renderSim(box, sim, { t, captures: state.captures, shot, rectOf, lang: state.lang, notes: notes(slide) });
}

function quizSlide(box, slide, mod) {
  box.append(el("h2", {}, t("quiz")), el("p", { class: "muted" }, t("quizLead")));
  const quiz = el("div", { class: "quiz" });
  let right = 0, answered = 0;
  mod.quiz.forEach((q, k) => {
    const fs = el("fieldset", {}, [el("legend", {}, `${k + 1}. ${q.q}`)]);
    const why = el("p", { class: "why", "aria-live": "polite" });
    const shuffled = q.options.map((o, j) => ({ o, j })).sort((a, b) => ((a.j * 7 + k * 3) % 5) - ((b.j * 7 + k * 3) % 5));
    shuffled.forEach(({ o }) => {
      const b = el("button", { type: "button", class: "answer" }, o.text);
      b.addEventListener("click", () => {
        if (fs.dataset.done) return;
        fs.dataset.done = "1"; answered += 1;
        if (o.correct) right += 1;
        b.classList.add(o.correct ? "right" : "wrong");
        fs.querySelectorAll(".answer").forEach((x, xi) => { if (shuffled[xi].o.correct) x.classList.add("right"); x.setAttribute("aria-disabled", "true"); });
        why.textContent = `${o.correct ? "✓ " : "✗ "}${o.why}${o.correct ? "" : ` ${shuffled.find((s) => s.o.correct).o.why}`}`;
        if (answered === mod.quiz.length) finish();
      });
      fs.append(b);
    });
    fs.append(why);
    quiz.append(el("div", { class: "question card" }, [fs]));
  });
  box.append(quiz);
  const result = el("div", { "aria-live": "polite" });
  box.append(result);
  function finish() {
    state.store.quiz[mod.id] = { score: right, total: mod.quiz.length };
    state.store.completed[mod.id] = new Date().toISOString().slice(0, 10);
    save();
    result.append(el("p", { class: "objective" }, [el("b", {}, "✓"), t("score", right, mod.quiz.length)]));
    const next = document.getElementById("next-slide");
    if (next) next.focus();
  }
}

function renderComplete(box, mod) {
  const order = visibleModules();
  const k = order.indexOf(mod);
  const nextMod = mod.id === "tour" ? state.byId.welcome : order[k + 1];
  const medal = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  medal.setAttribute("class", "medal"); medal.setAttribute("viewBox", "0 0 92 92"); medal.setAttribute("aria-hidden", "true");
  medal.innerHTML = '<circle cx="46" cy="46" r="40"/><path d="M28 47 L41 60 L65 34"/>';
  const q = state.store.quiz[mod.id];
  box.append(el("div", { class: "complete card" }, [
    medal, el("h2", {}, `${t("completeTitle")}: ${mod.title}`),
    q ? el("p", { class: "muted" }, t("score", q.score, q.total)) : el("span"),
    el("p", {}, nextMod ? `${t("completeLead")} ${nextMod.title}.` : t("nextLead")),
    el("p", { class: "hero-actions" }, [
      nextMod ? el("a", { class: "button", href: `#/m/${nextMod.id}/0` }, `${t("nextModule")} →`) : el("a", { class: "button", href: "#/next" }, `${t("nextTitle")} →`),
      el("a", { class: "button ghost", href: `#/m/${mod.id}/${slidesOf(mod).length - 1}` }, t("retry")),
      el("a", { class: "button ghost", href: "#/" }, t("backHome")),
    ]),
  ]));
  if (!state.store.completed[mod.id]) { state.store.completed[mod.id] = new Date().toISOString().slice(0, 10); save(); }
}

// --- Glossary, cheat sheet, next steps ----------------------------------------------------
function renderGlossary(main, focus) {
  main.append(el("h1", {}, t("glossaryTitle")), el("p", { class: "muted" }, t("glossaryLead")));
  const input = el("input", { class: "filter", type: "search", "aria-label": t("filter"), placeholder: t("filter") });
  const list = el("dl", { class: "glossary-list" });
  const sorted = [...state.glossary].sort((a, b) => a.term.localeCompare(b.term));
  sorted.forEach((g) => {
    const id = `term-${g.term.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
    const card = el("div", { class: "card", id }, [el("dt", {}, g.term), el("dd", {}, g.def)]);
    if (g.analogy) card.append(el("dd", { class: "muted" }, `≈ ${g.analogy}`));
    card.dataset.text = `${g.term} ${(g.aliases || []).join(" ")} ${g.def}`.toLowerCase();
    list.append(card);
  });
  input.addEventListener("input", () => { const q = input.value.toLowerCase(); list.querySelectorAll(".card").forEach((c) => { c.hidden = q && !c.dataset.text.includes(q); }); });
  main.append(input, list);
  if (focus) { const n = document.getElementById(`term-${focus}`); if (n) setTimeout(() => n.scrollIntoView({ block: "center" }), 50); }
}

function renderCheat(main) {
  main.append(el("h1", {}, t("cheatTitle")), el("p", { class: "muted" }, t("cheatLead")));
  const printBtn = el("button", { type: "button" }, t("print"));
  printBtn.addEventListener("click", () => window.print());
  main.append(el("div", { class: "toolbar" }, [printBtn]));
  const cheat = el("div", { class: "cheat" });
  visibleModules().forEach((m, i) => {
    const items = m.slides.filter((s) => s.title && s.type !== "sim").map((s) => el("li", {}, [el("b", {}, `${s.title}. `), s.result || s.objective || ""]));
    items.push(el("li", {}, [el("b", {}, `${t("tryIt")}: `), m.try.task]));
    cheat.append(el("section", {}, [el("h3", {}, `${i + 1}. ${m.title}`), el("p", { class: "muted small" }, m.summary), el("ul", {}, items)]));
  });
  main.append(cheat);
}

function renderNext(main) {
  main.append(el("h1", {}, t("nextTitle")), el("p", { class: "muted" }, t("nextLead")));
  const steps = state.lang === "es" ? [
    ["Agregá tu dominio", "En Scopes, agregá el dominio real de tu organización y publicá el registro TXT. El descubrimiento arranca solo."],
    ["Traé lo que ya tenés", "Importá tu inventario o el último reporte de Shadowserver. Si tenés una clave de Shodan, ponela en el .env y reiniciá."],
    ["Firmá tus reglas", "Elegí el nivel más bajo que te sirva, una ventana con alguien de guardia y el contacto que puede frenar todo."],
    ["Fijá tus plazos", "Revisá los objetivos de respuesta (3, 14 y 60 días) y ajustalos a lo que tu equipo puede cumplir."],
    ["Armá la rutina", "Cada lunes: qué cambió y Fix first. Cada mes: reporte y paquete de evidencia."],
  ] : [
    ["Add your domain", "On Scopes, add your organization's real domain and publish the TXT record. Discovery starts by itself."],
    ["Bring what you already have", "Import your inventory or your latest Shadowserver report. If you have a Shodan key, put it in .env and restart."],
    ["Sign your rules", "Pick the lowest level that serves you, a window when someone is on call, and the contact who can stop everything."],
    ["Set your deadlines", "Review the response targets (3, 14 and 60 days) and adjust them to what your team can meet."],
    ["Make it a routine", "Every Monday: what changed and Fix first. Every month: the report and the evidence pack."],
  ];
  const list = el("ol", { class: "steps" });
  steps.forEach(([a, b], k) => list.append(el("li", {}, [el("div", { class: "card module-card" }, [el("span", { class: "num" }, String(k + 1)), el("span", {}, [el("h3", {}, a), el("p", {}, b)])])])));
  main.append(list, el("p", { class: "hero-actions" }, [el("a", { class: "button", href: state.store.base, target: "_blank", rel: "noopener noreferrer" }, `${t("openApp")} ↗`), el("a", { class: "button ghost", href: "#/cheatsheet" }, t("cheatTitle"))]));
}

// --- Search -------------------------------------------------------------------------------
function searchIndex() {
  const items = [];
  visibleModules().forEach((m) => {
    items.push({ title: m.title, where: `${t("module")} · ${m.summary}`, href: `#/m/${m.id}/0`, text: `${m.title} ${m.summary} ${m.try.task}` });
    slidesOf(m).forEach((s, k) => {
      if (s.type === "quiz" || s.type === "video") return;
      const parts = [s.title, s.objective, ...(s.body || []), s.analogy, s.mistake, ...(s.steps || []).map((x) => `${x.title} ${x.text}`), ...(s.hotspots || []).map((x) => `${x.title} ${x.text} ${x.next}`), ...(s.options || []).map((o) => `${o.title} ${o.good} ${o.risk} ${o.when}`)];
      items.push({ title: s.title, where: m.title, href: `#/m/${m.id}/${k}`, text: parts.filter(Boolean).join(" ").replace(/\[\[([^|\]]+)\|?([^\]]*)\]\]/g, "$1 $2") });
    });
  });
  state.glossary.forEach((g) => items.push({ title: g.term, where: t("glossary"), href: `#/glossary/${g.term.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`, text: `${g.term} ${(g.aliases || []).join(" ")} ${g.def}` }));
  return items;
}
const STOP = new Set("a an the of to do i how what is are in on for my can como cómo que qué el la los las un una de del en mi es son para por y o".split(" "));
const norm = (s) => s.toLowerCase().normalize("NFD").replace(/[̀-ͯ]/g, "");
function search(q) {
  const words = norm(q).split(/[^a-z0-9.]+/).filter((w) => w.length > 1 && !STOP.has(w));
  if (!words.length) return [];
  return searchIndex().map((it) => {
    const title = norm(it.title), text = norm(it.text);
    let score = 0;
    words.forEach((w) => { const stem = w.length > 5 ? w.slice(0, -2) : w; if (title.includes(stem)) score += 4; if (text.includes(stem)) score += 1; });
    return { ...it, score };
  }).filter((x) => x.score >= Math.max(2, words.length)).sort((a, b) => b.score - a.score).slice(0, 8);
}
function setupSearch() {
  const input = document.getElementById("search-input");
  const box = document.getElementById("search-results");
  const form = document.getElementById("search-form");
  let active = -1;
  const show = () => {
    clear(box);
    const q = input.value.trim();
    if (!q) { box.hidden = true; return; }
    const results = search(q);
    if (!results.length) box.append(el("p", { class: "none" }, t("noResults")));
    results.forEach((r) => box.append(el("a", { href: r.href, role: "option" }, [r.title, el("span", { class: "where" }, r.where)])));
    box.hidden = false; active = -1;
  };
  input.addEventListener("input", show);
  input.addEventListener("keydown", (e) => {
    const links = [...box.querySelectorAll("a")];
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      active = (active + (e.key === "ArrowDown" ? 1 : -1) + links.length) % Math.max(links.length, 1);
      links.forEach((l, k) => l.setAttribute("aria-selected", String(k === active)));
    } else if (e.key === "Escape") { box.hidden = true; }
  });
  form.addEventListener("submit", (e) => { e.preventDefault(); const links = box.querySelectorAll("a"); const pick = links[Math.max(active, 0)]; if (pick) { location.hash = pick.getAttribute("href"); box.hidden = true; input.blur(); } });
  box.addEventListener("click", (e) => { if (e.target.closest("a")) { box.hidden = true; input.value = ""; } });
  document.addEventListener("click", (e) => { if (!form.contains(e.target)) box.hidden = true; });
}

// --- Keyboard, swipe, settings, language ------------------------------------------------------
function setupInput() {
  document.addEventListener("keydown", (e) => {
    const target = e.target instanceof Element ? e.target : document.body;
    if (target.closest("input, textarea, select, video, dialog, .stage-shot.clickable") || e.altKey || e.ctrlKey || e.metaKey) return;
    const m = location.hash.match(/^#\/m\/([^/]+)\/(\d+)/);
    if (!m) return;
    const box = document.querySelector(".slide");
    if (e.key === "ArrowRight") {
      if (box?.stepper && box.stepper.current < box.stepper.count - 1) { box.stepper.go(box.stepper.current + 1); e.preventDefault(); return; }
      location.hash = `#/m/${m[1]}/${Number(m[2]) + 1}`;
    } else if (e.key === "ArrowLeft") {
      if (box?.stepper && box.stepper.current > 0) { box.stepper.go(box.stepper.current - 1); e.preventDefault(); return; }
      location.hash = `#/m/${m[1]}/${Math.max(0, Number(m[2]) - 1)}`;
    }
  });
  let x0 = null;
  document.addEventListener("touchstart", (e) => { x0 = e.touches[0].clientX; }, { passive: true });
  document.addEventListener("touchend", (e) => {
    if (x0 === null) return;
    const dx = e.changedTouches[0].clientX - x0; x0 = null;
    const m = location.hash.match(/^#\/m\/([^/]+)\/(\d+)/);
    if (!m || Math.abs(dx) < 70 || e.target.closest(".stage-shot, .video, input, textarea")) return;
    location.hash = `#/m/${m[1]}/${Math.max(0, Number(m[2]) + (dx < 0 ? 1 : -1))}`;
  });
}
function setupSettings() {
  const dialog = document.getElementById("settings");
  const input = document.getElementById("base-url");
  document.getElementById("settings-open").addEventListener("click", () => { input.value = state.store.base; dialog.showModal(); });
  document.getElementById("settings-save").addEventListener("click", (e) => {
    e.preventDefault();
    try { const u = new URL(input.value); if (u.protocol === "http:" || u.protocol === "https:") state.store.base = u.origin; } catch { /* keep */ }
    save(); dialog.close(); live(t("saved")); route();
  });
  document.getElementById("reset-progress").addEventListener("click", () => {
    if (!window.confirm(t("resetConfirm"))) return;
    Object.assign(state.store, { seen: {}, quiz: {}, completed: {}, last: "" }); save(); dialog.close(); route();
  });
  document.getElementById("lang-toggle").addEventListener("click", async () => {
    state.store.lang = state.lang === "en" ? "es" : "en"; save();
    await loadContent(state.store.lang); live(t("langSwitched")); route();
  });
}

// A slow tour of the hero screenshot.
function spotlightLoop(stage, capture, marks) {
  const hole = el("div", { class: "hole", "aria-hidden": "true" });
  stage.append(hole);
  let k = 0;
  const step = () => { const r = rectOf(capture, marks[k % marks.length]); if (r) place(hole, r); k += 1; };
  requestAnimationFrame(step);
  if (!window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    const timer = setInterval(() => { if (!document.body.contains(stage)) clearInterval(timer); else step(); }, 2600);
  }
}

async function boot() {
  load();
  try { state.captures = await fetchJson("media/captures/manifest.json"); } catch { state.captures = {}; }
  const lang = state.store.lang || (navigator.language || "en").slice(0, 2);
  await loadContent(lang === "es" ? "es" : "en");
  setupSearch(); setupInput(); setupSettings();
  window.addEventListener("hashchange", route);
  route();
}
boot();
