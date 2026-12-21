// The lesson player: the course menu by color, the slides, "your turn", the quick check and the
// end of a lesson. Each slide shows one idea, with the real screen when there is one.
import { el, clear, icon, rich } from "./dom.js";
import {
  state, t, live, save, slidesOf, lessonsOf, isDone, groupOf, nextLesson, tone,
  shot, rectOf, place, reducedMotion,
} from "./state.js";
import { renderSim } from "./sims.js";
import { videoSlide } from "./video.js";

// --- Course menu ------------------------------------------------------------------------------
export function courseNav(current) {
  const nav = el("nav", { class: "course-nav", id: "course-nav", "aria-label": t("courseMenu") });
  const close = el("button", { type: "button", class: "ghost icon-btn nav-close", "aria-label": t("closeMenu") }, [icon("close")]);
  nav.append(el("div", { class: "nav-top" }, [el("a", { class: "nav-title", href: "#/course" }, t("navCourse")), close]));
  state.course.groups.forEach((g) => {
    const list = lessonsOf(g.id);
    const done = list.filter((l) => isDone(l.id)).length;
    const open = current && current.group === g.id;
    const summary = el("summary", {}, [
      el("span", { class: "dot", "aria-hidden": "true" }),
      el("span", { class: "name" }, g.title),
      el("span", { class: "count" }, `${done}/${list.length}`),
    ]);
    const ol = el("ol");
    list.forEach((l) => {
      const a = el("a", { href: `#/l/${l.id}`, class: isDone(l.id) ? "done" : null }, [
        isDone(l.id) ? icon("check", "icon tick") : el("span", { class: "tick-space", "aria-hidden": "true" }),
        el("span", {}, l.title),
      ]);
      if (current && current.id === l.id) a.setAttribute("aria-current", "page");
      ol.append(el("li", {}, [a]));
    });
    const badge = state.store.badges[g.id];
    ol.append(el("li", { class: "nav-quiz" }, [el("a", { href: `#/q/${g.id}` }, [icon(badge ? "medal" : "flag", "icon"), el("span", {}, t("moduleCheck"))])]));
    nav.append(el("details", { class: `nav-group ${tone(g)}`, open: open || null }, [summary, ol]));
  });
  return nav;
}

function drawer(layout, nav) {
  const toggle = el("button", { type: "button", class: "ghost nav-toggle", "aria-controls": "course-nav", "aria-expanded": "false" }, [icon("menu"), t("courseMenu")]);
  const shade = el("div", { class: "nav-shade", hidden: true });
  const set = (open) => {
    layout.classList.toggle("nav-open", open);
    toggle.setAttribute("aria-expanded", String(open));
    shade.hidden = !open;
    if (open) nav.querySelector("a[aria-current], a")?.focus();
    else toggle.focus({ preventScroll: true });
  };
  toggle.addEventListener("click", () => set(!layout.classList.contains("nav-open")));
  nav.querySelector(".nav-close").addEventListener("click", () => set(false));
  shade.addEventListener("click", () => set(false));
  nav.addEventListener("keydown", (e) => { if (e.key === "Escape" && layout.classList.contains("nav-open")) set(false); });
  layout.append(shade);
  return toggle;
}

// --- The player ---------------------------------------------------------------------------------
export function renderLesson(main, lesson, index) {
  const group = groupOf(lesson);
  const slides = slidesOf(lesson);
  const i = Math.max(0, Math.min(index, slides.length));
  const route = (k) => `#/l/${lesson.id}/${k}`;
  const layout = el("div", { class: `lesson ${tone(group)}` });
  const nav = courseNav(lesson.hidden ? null : lesson);
  const body = el("div", { class: "lesson-main" });
  layout.append(nav, body);

  const list = lessonsOf(lesson.group);
  const where = lesson.hidden ? t("tourName") : group.title;
  const crumbs = el("p", { class: "crumbs" }, [
    el("a", { href: "#/" }, t("home")), el("span", { "aria-hidden": "true" }, " / "),
    lesson.hidden ? el("span", {}, where) : el("a", { href: `#/g/${group.id}` }, [el("span", { class: "dot", "aria-hidden": "true" }), where]),
  ]);
  const meta = el("p", { class: "lesson-meta" }, [
    lesson.hidden ? null : el("span", {}, t("lessonOf", list.indexOf(lesson) + 1, list.length)),
    el("span", {}, [icon("clock"), t("minutes", lesson.minutes)]),
    lesson.video ? el("span", {}, [icon("video"), t("hasVideo")]) : null,
    lesson.sim ? el("span", {}, [icon("practice"), t("hasPractice")]) : null,
    lesson.screen ? el("span", { class: "on-screen" }, [`${t("screenOf")} `, el("span", { class: "chip", lang: "en", translate: "no" }, lesson.screen)]) : null,
  ]);
  const bar = el("div", { class: "progress", role: "group", "aria-label": lesson.title });
  slides.forEach((s, k) => {
    const b = el("a", { href: route(k), class: "seg", "aria-label": `${k + 1}. ${s.title || ""}` });
    if (k === i) b.setAttribute("aria-current", "step");
    else if (state.store.seen[s.key]) b.classList.add("seen");
    bar.append(b);
  });
  const end = el("a", { href: route(slides.length), class: `seg end${isDone(lesson.id) ? " seen" : ""}`, "aria-label": t("lessonDone") });
  if (i === slides.length) end.setAttribute("aria-current", "step");
  bar.append(end);
  const head = el("header", { class: "lesson-head" }, [drawer(layout, nav), crumbs, el("h1", {}, lesson.title), meta, bar]);
  body.append(head);

  const box = el("section", { class: "slide", "aria-labelledby": "slide-title" });
  if (i >= slides.length) renderComplete(box, lesson);
  else {
    const slide = slides[i];
    state.store.seen[slide.key] = 1;
    box.classList.add(`slide-${slide.type}`);
    RENDER[slide.type](box, slide, lesson);
    if (slide.path) {
      box.append(el("p", { class: "slide-link" }, el("a", { class: "button ghost", href: appUrl(slide.path), target: "_blank", rel: "noopener noreferrer" }, [t("tryIt"), icon("external")])));
    }
    live(t("slideOf", i + 1, slides.length, slide.title || ""));
  }
  state.store.last = route(i);
  save();
  body.append(box);

  if (i < slides.length) {
    const prev = el("a", { class: "button ghost", href: route(Math.max(0, i - 1)) }, [icon("back"), t("previous")]);
    if (i === 0) { prev.setAttribute("aria-disabled", "true"); prev.setAttribute("tabindex", "-1"); }
    const next = el("a", { class: "button", href: route(i + 1), id: "next-slide" }, [t("next"), icon("arrow")]);
    body.append(el("nav", { class: "player-foot", "aria-label": lesson.title }, [
      prev, el("span", { class: "kbd-hint" }, [el("kbd", {}, "←"), " ", el("kbd", {}, "→"), ` ${t("keyboard")}`]), next,
    ]));
  }
  main.append(layout);
}

// --- Slides -------------------------------------------------------------------------------------
function header(box, slide) {
  box.append(el("h2", { id: "slide-title" }, slide.title));
  if (slide.lead) box.append(el("p", { class: "lead" }, rich(slide.lead)));
}
function tipLine(slide) {
  const kind = slide.warn ? "warn" : slide.tip ? "tip" : "";
  if (!kind) return null;
  return el("p", { class: `tip ${kind}` }, [icon(kind, "tip-icon"), el("span", {}, [el("b", {}, kind === "warn" ? t("watchOut") : t("tip")), " ", rich(slide[kind])])]);
}
function more(slide) {
  if (!slide.more || !slide.more.length) return null;
  return el("details", { class: "more" }, [el("summary", {}, t("seeMore")), ...slide.more.map((p) => el("p", {}, rich(p)))]);
}
function points(list) {
  const ul = el("ul", { class: "points" });
  list.forEach((p) => {
    const label = p.tone ? el("span", { class: `badge tone-${p.tone}` }, p.label) : el("b", { class: "point-label" }, p.label);
    ul.append(el("li", {}, [p.label ? label : null, el("span", { class: "point-text" }, rich(p.text))]));
  });
  return ul;
}

function introSlide(box, slide) {
  const cards = [
    ["hand", t("introTouch"), slide.touch, ""],
    ["eye", t("introAfter"), slide.after, ""],
    ["oops", t("introMistake"), slide.mistake, "mistake"],
  ].filter((c) => c[2]);
  box.append(
    el("h2", { id: "slide-title", class: "kicker" }, slide.title),
    el("p", { class: "idea" }, rich(slide.idea)),
    slide.like ? el("figure", { class: "like" }, [icon("quote", "icon quote"), el("figcaption", {}, t("introLike")), el("p", {}, rich(slide.like))]) : null,
    el("div", { class: "intro-cards" }, cards.map(([ic, title, text, cls]) => el("article", { class: `intro-card ${cls}` }, [
      el("h3", {}, [icon(ic, "icon card-icon"), title]), el("p", {}, rich(text)),
    ]))),
  );
}

function textSlide(box, slide) {
  const col = el("div", { class: "text-slide" });
  header(col, slide);
  (slide.body || []).forEach((p) => col.append(el("p", { class: "body" }, rich(p))));
  if (slide.points) col.append(points(slide.points));
  col.append(tipLine(slide) || "", more(slide) || "");
  box.append(col);
}

// A tall screenshot may not fit on the page: scroll until the marked region can be seen.
function keepInView(stage, [, y, , h]) {
  const { top, height } = stage.getBoundingClientRect();
  const from = top + (height * y) / 100 - 90, to = top + (height * (y + h)) / 100 + 24 - window.innerHeight;
  const by = to > 0 ? Math.min(to, from) : Math.min(0, from);
  if (by) window.scrollBy({ top: by, behavior: reducedMotion() ? "auto" : "smooth" });
}

function spotlightSlide(box, slide) {
  header(box, slide);
  const stage = shot(slide.capture, `${t("screenOf")} ${slide.title}`, true);
  const hole = el("div", { class: "hole", "aria-hidden": "true" });
  const marker = el("span", { class: "marker", "aria-hidden": "true" }, "1");
  const arrow = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  arrow.setAttribute("class", "arrow"); arrow.setAttribute("viewBox", "0 0 64 64"); arrow.setAttribute("aria-hidden", "true");
  ["M58 58 C 40 56, 22 44, 10 12", "M4 22 L10 10 L20 18"].forEach((d) => {
    const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
    p.setAttribute("d", d);
    arrow.append(p);
  });
  stage.append(hole, marker, arrow);
  const list = el("ol", { class: "steps" });
  const select = (k, announce = true) => {
    const step = slide.steps[k];
    const r = rectOf(slide.capture, step.mark) || [0, 0, 100, 100];
    place(hole, r);
    marker.textContent = String(k + 1);
    marker.style.setProperty("left", `${r[0]}%`); marker.style.setProperty("top", `${r[1]}%`);
    const ax = Math.min(r[0] + r[2] - 1, 94), ay = Math.min(r[1] + r[3] - 2, 90);
    arrow.style.setProperty("left", `${ax}%`); arrow.style.setProperty("top", `${ay}%`);
    arrow.classList.toggle("above", ay > 70);
    arrow.querySelectorAll("path").forEach((p) => { p.style.setProperty("animation", "none"); p.getBoundingClientRect(); p.style.removeProperty("animation"); });
    list.querySelectorAll("button").forEach((b, j) => b.setAttribute("aria-current", String(j === k)));
    box.stepper.current = k;
    if (announce) { live(`${k + 1}. ${step.title}`); keepInView(stage, r); }
  };
  slide.steps.forEach((s, k) => {
    const b = el("button", { type: "button" }, [el("span", { class: "num" }, String(k + 1)), el("span", {}, [el("b", {}, s.title), el("span", { class: "text" }, rich(s.text))])]);
    b.addEventListener("click", (e) => { if (!e.target.closest(".term")) select(k); });
    list.append(el("li", {}, [b]));
  });
  const aside = el("div", { class: "aside" }, [list]);
  aside.append(tipLine(slide) || "", more(slide) || "");
  box.append(el("div", { class: "slide-grid" }, [stage, aside]));
  box.stepper = { count: slide.steps.length, current: 0, go: (k) => select(k) };
  requestAnimationFrame(() => select(0, false));
}

function hotspotSlide(box, slide) {
  header(box, slide);
  const stage = shot(slide.capture, `${t("screenOf")} ${slide.title}`, true);
  const card = el("div", { class: "hotspot-card", "aria-live": "polite" }, [el("p", { class: "muted" }, t("tapDot"))]);
  const dots = [];
  const show = (k) => {
    const h = slide.hotspots[k];
    dots.forEach((d, j) => d.setAttribute("aria-expanded", String(j === k)));
    clear(card);
    card.append(el("h3", {}, [el("span", { class: "num" }, String(k + 1)), h.title]), el("p", {}, rich(h.text)));
    box.stepper.current = k;
  };
  slide.hotspots.forEach((h, k) => {
    const r = rectOf(slide.capture, h.mark);
    if (!r) return;
    const dot = el("button", { type: "button", class: "hotspot", "aria-expanded": "false", "aria-label": `${k + 1}. ${h.title}` }, String(k + 1));
    dot.style.setProperty("left", `${r[0] + Math.min(r[2] / 2, 6)}%`);
    dot.style.setProperty("top", `${r[1] + Math.min(r[3] / 2, 5)}%`);
    dot.addEventListener("click", () => show(k));
    stage.append(dot);
    dots[k] = dot;
  });
  const aside = el("div", { class: "aside" }, [card]);
  aside.append(tipLine(slide) || "", more(slide) || "");
  box.append(el("div", { class: "slide-grid" }, [stage, aside]));
  box.stepper = { count: slide.hotspots.length, current: -1, go: (k) => show(k) };
}

function compareSlide(box, slide) {
  header(box, slide);
  const grid = el("div", { class: `choices n${slide.options.length}` });
  slide.options.forEach((o) => {
    const title = o.tone ? el("h3", {}, [el("span", { class: `badge tone-${o.tone}` }, o.title)]) : el("h3", {}, o.title);
    const top = el("div", { class: "choice-top" }, [title]);
    if (o.best) top.append(el("span", { class: "best-tag" }, t("usualChoice")));
    const card = el("article", { class: `choice${o.best ? " best" : ""}` }, [top, el("p", {}, rich(o.text))]);
    if (o.when) card.append(el("p", { class: "when" }, [el("b", {}, `${t("bestWhen")} `), rich(o.when)]));
    grid.append(card);
  });
  box.append(grid, tipLine(slide) || "", more(slide) || "");
}

// "What if…?": cards that turn over to show what happens.
function whatifSlide(box, slide) {
  header(box, slide);
  box.append(el("p", { class: "hint" }, [icon("hand"), t("flipHint")]));
  const grid = el("ul", { class: `flips n${slide.cases.length}` });
  slide.cases.forEach((c) => {
    const front = el("span", { class: "face front" }, [el("span", { class: "face-label" }, t("whatIfLabel")), el("span", { class: "face-text" }, rich(c.if, { links: false }))]);
    const back = el("span", { class: "face back", "aria-hidden": "true" }, [el("span", { class: "face-label" }, t("then")), el("span", { class: "face-text" }, rich(c.then, { links: false }))]);
    const b = el("button", { type: "button", class: `flip case-${c.tone || "gray"}`, "aria-pressed": "false" }, [front, back]);
    b.addEventListener("click", () => {
      const on = b.getAttribute("aria-pressed") !== "true";
      b.setAttribute("aria-pressed", String(on));
      back.setAttribute("aria-hidden", String(!on));
      front.setAttribute("aria-hidden", String(on));
    });
    grid.append(el("li", {}, [b]));
  });
  box.append(grid, tipLine(slide) || "");
}

function simSlide(box, slide) {
  header(box, slide);
  const sim = state.sims[slide.sim];
  if (sim) renderSim(box, sim);
}

function appUrl(path) {
  return state.store.base.replace(/\/$/, "") + path;
}

function trySlide(box, slide, lesson) {
  const url = appUrl(lesson.try.path);
  box.append(el("div", { class: "try-card" }, [
    el("p", { class: "eyebrow" }, t("yourTurn")),
    el("h2", { id: "slide-title" }, t("tryIt")),
    el("p", { class: "task" }, rich(lesson.try.task)),
    el("a", { class: "button big", href: url, target: "_blank", rel: "noopener noreferrer" }, [t("openApp"), icon("external")]),
    el("p", { class: "help" }, t("tryNote", state.store.base)),
  ]));
}

// One question at the end of a lesson. The first answer is what counts for progress.
export function questionBlock(quiz, { onAnswer } = {}) {
  const wrap = el("fieldset", { class: "question" }, [el("legend", {}, rich(quiz.q, { links: false }))]);
  const feedback = el("div", { class: "feedback-box", "aria-live": "polite" });
  const options = quiz.options.map((o, k) => ({ o, k }));
  let answered = false;
  options.forEach(({ o }) => {
    const b = el("button", { type: "button", class: "answer" }, [el("span", { class: "mark", "aria-hidden": "true" }), el("span", {}, rich(o.text, { links: false }))]);
    b.addEventListener("click", () => {
      wrap.querySelectorAll(".answer").forEach((x) => x.classList.remove("picked"));
      b.classList.add("picked", o.correct ? "right" : "wrong");
      clear(feedback);
      feedback.append(el("p", { class: `feedback ${o.correct ? "ok" : "no"}` }, [el("b", {}, o.correct ? t("correct") : t("notQuite")), " ", rich(o.why, { links: false })]));
      if (!answered && onAnswer) onAnswer(Boolean(o.correct));
      answered = true;
    });
    wrap.append(b);
  });
  wrap.append(feedback);
  return wrap;
}

function checkSlide(box, slide, lesson) {
  box.append(el("h2", { id: "slide-title" }, t("check")), el("p", { class: "lead" }, t("checkLead")));
  box.append(questionBlock(lesson.quiz, {
    onAnswer: (ok) => {
      if (!(lesson.id in state.store.checks)) { state.store.checks[lesson.id] = ok; save(); }
    },
  }));
}

function renderComplete(box, lesson) {
  const first = !state.store.lessons[lesson.id];
  state.store.lessons[lesson.id] = new Date().toISOString().slice(0, 10);
  save();
  const group = groupOf(lesson);
  const card = el("div", { class: "complete" }, [
    el("div", { class: `seal${first && !reducedMotion() ? " pop" : ""}`, "aria-hidden": "true" }, [icon("check", "icon")]),
    el("p", { class: "eyebrow" }, t("lessonDone")),
    el("h2", { id: "slide-title" }, lesson.title),
    el("p", { class: "lead" }, rich(lesson.summary)),
  ]);
  const actions = el("div", { class: "actions" });
  if (lesson.hidden) {
    card.append(el("p", {}, t("tourDone")));
    actions.append(el("a", { class: "button", href: "#/" }, [t("paths"), icon("arrow")]), el("a", { class: "button ghost", href: "#/l/welcome" }, t("seeCourse")));
  } else {
    const next = nextLesson(lesson);
    const list = lessonsOf(lesson.group);
    const lastOfGroup = list[list.length - 1] === lesson;
    if (lastOfGroup) {
      card.append(el("p", {}, t("moduleDoneLead")));
      actions.append(el("a", { class: "button", href: `#/q/${group.id}` }, [icon("medal"), t("takeQuiz")]));
      if (next) actions.append(el("a", { class: "button ghost", href: `#/l/${next.id}` }, [t("nextLesson"), icon("arrow")]));
    } else if (next) {
      card.append(el("p", { class: "up-next" }, [el("b", {}, `${t("upNext")} `), next.title]));
      actions.append(el("a", { class: "button", href: `#/l/${next.id}` }, [t("nextLesson"), icon("arrow")]), el("a", { class: "button ghost", href: `#/g/${group.id}` }, t("backToModule")));
    }
    if (!next) {
      card.append(el("p", {}, t("courseDone")));
      actions.append(el("a", { class: "button", href: "#/next" }, [t("nextTitle"), icon("arrow")]));
    }
  }
  card.append(actions);
  box.append(card);
  live(t("lessonDone"));
}

const RENDER = {
  intro: introSlide, text: textSlide, spotlight: spotlightSlide, hotspots: hotspotSlide,
  compare: compareSlide, whatif: whatifSlide, sim: simSlide, video: videoSlide, try: trySlide, check: checkSlide,
};
