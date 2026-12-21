// Pages around the lessons: start, course map, module, module check, glossary, summary, next steps.
import { el, clear, icon, rich, slug } from "./dom.js";
import {
  state, t, live, save, visibleLessons, lessonsOf, isDone, pathOf, minutesOf, tone,
  quizTotal, passMark, firstOpen, nextLesson, shot, rectOf, place, reducedMotion,
} from "./state.js";
import { questionBlock } from "./player.js";

const lessonMeta = (l) => el("span", { class: "stop-meta" }, [
  t("minutes", l.minutes),
  l.video ? el("span", { class: "tag-icon", title: t("hasVideo") }, [icon("video"), el("span", { class: "visually-hidden" }, t("hasVideo"))]) : null,
  l.sim ? el("span", { class: "tag-icon", title: t("hasPractice") }, [icon("practice"), el("span", { class: "visually-hidden" }, t("hasPractice"))]) : null,
]);
function bar(done, total, label) {
  const b = el("span", { class: "bar", role: "img", "aria-label": label });
  const fill = el("span", { class: "fill" });
  fill.style.setProperty("width", `${total ? Math.round((done / total) * 100) : 0}%`);
  b.append(fill);
  return b;
}
function ring(fraction) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 46 46"); svg.setAttribute("class", "ring"); svg.setAttribute("aria-hidden", "true");
  const c = 2 * Math.PI * 18;
  [["track", null], ["value", c * (1 - fraction)]].forEach(([cls, offset]) => {
    const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
    circle.setAttribute("class", cls); circle.setAttribute("cx", "23"); circle.setAttribute("cy", "23"); circle.setAttribute("r", "18");
    if (offset !== null) { circle.setAttribute("stroke-dasharray", String(c)); circle.setAttribute("stroke-dashoffset", String(offset)); }
    svg.append(circle);
  });
  return svg;
}

// The lesson to continue with: the last one opened, or the one after it when it is finished.
function resumeTarget() {
  const m = (state.store.last || "").match(/^#\/l\/([^/]+)\/?(\d+)?/);
  const lesson = m && state.lessonById[m[1]];
  if (!lesson) return null;
  if (isDone(lesson.id) && !lesson.hidden) {
    const next = nextLesson(lesson);
    return next && !isDone(next.id) ? { href: `#/l/${next.id}`, lesson: next } : null;
  }
  return { href: state.store.last, lesson };
}

// A slow walk of the hero screenshot.
function spotlightLoop(stage, capture, marks) {
  const hole = el("div", { class: "hole soft", "aria-hidden": "true" });
  stage.append(hole);
  let k = 0;
  const step = () => { const r = rectOf(capture, marks[k % marks.length]); if (r) place(hole, r); k += 1; };
  requestAnimationFrame(step);
  if (!reducedMotion()) {
    const timer = setInterval(() => { if (!document.body.contains(stage)) clearInterval(timer); else step(); }, 2800);
  }
}

// --- Start page -------------------------------------------------------------------------------
export function renderHome(main) {
  const lessons = visibleLessons();
  const done = lessons.filter((l) => isDone(l.id)).length;
  const badges = state.course.groups.filter((g) => state.store.badges[g.id]).length;
  const resume = resumeTarget();
  const cta = el("div", { class: "cta" });
  if (resume) cta.append(el("a", { class: "button big", href: resume.href }, [icon("play"), t("resume", resume.lesson.title)]), el("a", { class: "button ghost big", href: "#/tour" }, t("start")));
  else cta.append(el("a", { class: "button big", href: "#/tour" }, [icon("play"), t("start")]), el("a", { class: "button ghost big", href: "#/course" }, t("seeCourse")));
  const stage = shot("home", t("heroAlt"), true);
  spotlightLoop(stage, "home", ["tiles", "fixfirst", "sidebar", "tutorial", "score"]);
  const hero = el("section", { class: "hero" }, [
    el("div", { class: "hero-text" }, [
      el("p", { class: "eyebrow" }, t("heroEyebrow")),
      el("h1", {}, t("heroTitle")),
      el("p", { class: "lead" }, t("heroLead")),
      cta,
      el("p", { class: "stats" }, [ring(lessons.length ? done / lessons.length : 0), el("span", {}, [t("progressOf", done, lessons.length), el("br"), t("badgesOf", badges, state.course.groups.length)])]),
    ]),
    el("figure", { class: "window" }, [
      el("div", { class: "window-bar", "aria-hidden": "true" }, [el("span"), el("span"), el("span"), el("span", { class: "url" }, "localhost:8765")]),
      stage,
    ]),
  ]);

  const news = el("ul", { class: "news" });
  state.course.whatsnew.forEach((n) => {
    const lesson = state.lessonById[n.lesson];
    const g = lesson && state.groupById[lesson.group];
    news.append(el("li", {}, [el("a", { class: `news-card ${tone(g)}`, href: `#/l/${n.lesson}` }, [
      el("span", { class: "news-top" }, [el("span", { class: "dot", "aria-hidden": "true" }), el("span", { class: "news-group" }, g ? g.short : ""), el("span", { class: "new-tag" }, t("newTag"))]),
      el("b", {}, n.title), el("span", { class: "news-text" }, rich(n.text, { links: false })),
    ])]));
  });

  const paths = el("ul", { class: "path-grid" });
  state.course.paths.filter((p) => p.id !== "tour").forEach((p) => {
    const d = p.lessons.filter((id) => isDone(id)).length;
    const mine = state.store.path === p.id;
    const go = el("button", { type: "button", class: mine ? null : "ghost" }, [d && d < p.lessons.length ? t("continue") : t("startPath"), icon("arrow")]);
    go.addEventListener("click", () => {
      state.store.path = p.id; save();
      location.hash = `#/l/${firstOpen(p.lessons).id}`;
    });
    paths.append(el("li", { class: `path-card${mine ? " mine" : ""}` }, [
      mine ? el("span", { class: "mine-tag" }, t("yourPath")) : null,
      el("h3", {}, p.title), el("p", {}, p.text),
      el("p", { class: "path-meta" }, [icon("clock"), `${t("minutes", minutesOf(p.lessons))} · ${t("lessonsCount", p.lessons.length)}`]),
      bar(d, p.lessons.length, t("pathProgress", d, p.lessons.length)),
      el("p", { class: "small muted" }, t("pathProgress", d, p.lessons.length)), go,
    ]));
  });

  const modules = el("ol", { class: "module-grid" });
  state.course.groups.forEach((g, k) => modules.append(el("li", {}, [moduleCard(g, k)])));

  main.append(el("div", { class: "home" }, [
    hero,
    el("section", { class: "band", "aria-labelledby": "news-title" }, [el("h2", { id: "news-title" }, t("whatsNew")), el("p", { class: "lead" }, t("whatsNewLead")), news]),
    el("section", { class: "band", id: "paths", "aria-labelledby": "paths-title" }, [el("h2", { id: "paths-title" }, t("paths")), el("p", { class: "lead" }, t("pathsLead")), paths]),
    el("section", { class: "band", "aria-labelledby": "modules-title" }, [el("h2", { id: "modules-title" }, t("modules")), el("p", { class: "lead" }, t("modulesLead")), modules]),
  ]));
}

function moduleCard(g, k) {
  const list = lessonsOf(g.id);
  const d = list.filter((l) => isDone(l.id)).length;
  const badge = state.store.badges[g.id];
  return el("a", { class: `module-card ${tone(g)}`, href: `#/g/${g.id}` }, [
    el("span", { class: "module-top" }, [el("span", { class: "eyebrow" }, t("moduleOf", k + 1, state.course.groups.length)), el("span", { class: `medal${badge ? " won" : ""}`, title: badge ? t("badgeEarned") : t("badgeLocked") }, [icon("medal"), el("span", { class: "visually-hidden" }, badge ? t("badgeEarned") : t("badgeLocked"))])]),
    el("b", { class: "module-title" }, g.title),
    el("span", { class: "module-sum" }, g.summary),
    el("span", { class: "module-meta" }, `${t("lessonsCount", list.length)} · ${t("minutes", minutesOf(list.map((l) => l.id)))}`),
    bar(d, list.length, t("pathProgress", d, list.length)),
  ]);
}

// --- Course map and module page ---------------------------------------------------------------
function stops(g, withSummary = false) {
  const ol = el("ol", { class: "stops" });
  lessonsOf(g.id).forEach((l, k) => {
    ol.append(el("li", {}, [el("a", { class: `stop${isDone(l.id) ? " done" : ""}`, href: `#/l/${l.id}` }, [
      el("span", { class: "stop-dot", "aria-hidden": "true" }, isDone(l.id) ? [icon("check")] : String(k + 1)),
      el("span", { class: "stop-body" }, [
        el("span", { class: "stop-title" }, [l.title, isDone(l.id) ? el("span", { class: "visually-hidden" }, ` (${t("done")})`) : null]),
        withSummary ? el("span", { class: "stop-sum" }, l.summary) : null,
        lessonMeta(l),
      ]),
    ])]));
  });
  const badge = state.store.badges[g.id];
  ol.append(el("li", {}, [el("a", { class: `stop quiz${badge ? " done" : ""}`, href: `#/q/${g.id}` }, [
    el("span", { class: "stop-dot", "aria-hidden": "true" }, [icon("medal")]),
    el("span", { class: "stop-body" }, [el("span", { class: "stop-title" }, t("moduleCheck")), el("span", { class: "stop-meta" }, badge ? t("badgeEarned") : t("badgeLocked"))]),
  ])]));
  return ol;
}

export function renderCourse(main) {
  const journey = el("ol", { class: "journey" });
  state.course.groups.forEach((g, k) => {
    const list = lessonsOf(g.id);
    const d = list.filter((l) => isDone(l.id)).length;
    journey.append(el("li", { class: `stage ${tone(g)}` }, [
      el("div", { class: "stage-head" }, [
        el("span", { class: "stage-num", "aria-hidden": "true" }, String(k + 1)),
        el("div", {}, [
          el("p", { class: "eyebrow" }, t("moduleOf", k + 1, state.course.groups.length)),
          el("h2", {}, [el("a", { href: `#/g/${g.id}` }, g.title)]),
          el("p", { class: "muted" }, g.summary),
          el("p", { class: "small muted" }, t("pathProgress", d, list.length)),
        ]),
      ]),
      stops(g),
    ]));
  });
  main.append(el("div", { class: "page course" }, [
    el("header", { class: "page-head" }, [el("h1", {}, t("mapTitle")), el("p", { class: "lead" }, t("mapLead")),
      el("p", {}, [el("a", { class: "button ghost", href: "#/tour" }, [icon("play"), t("start")])])]),
    journey,
  ]));
}

export function renderGroup(main, g) {
  const list = lessonsOf(g.id);
  const d = list.filter((l) => isDone(l.id)).length;
  const k = state.course.groups.indexOf(g);
  const start = firstOpen(list.map((l) => l.id));
  main.append(el("div", { class: `page group-page ${tone(g)}` }, [
    el("header", { class: "group-head" }, [
      el("p", { class: "crumbs" }, [el("a", { href: "#/course" }, t("navCourse")), el("span", { "aria-hidden": "true" }, " / "), t("moduleOf", k + 1, state.course.groups.length)]),
      el("h1", {}, [el("span", { class: "dot big", "aria-hidden": "true" }), g.title]),
      el("p", { class: "lead" }, g.summary),
      el("p", { class: "group-meta" }, `${t("lessonsCount", list.length)} · ${t("minutes", minutesOf(list.map((l) => l.id)))} · ${t("pathProgress", d, list.length)}`),
      bar(d, list.length, t("pathProgress", d, list.length)),
      el("div", { class: "cta" }, [
        el("a", { class: "button big", href: `#/l/${start.id}` }, [icon("play"), d ? t("continueModule") : t("startModule")]),
        el("a", { class: "button ghost big", href: `#/q/${g.id}` }, [icon("medal"), t("takeQuiz")]),
      ]),
    ]),
    stops(g, true),
  ]));
}

// --- Module check: one question at a time, from each lesson of the module --------------------
export function renderQuiz(main, g) {
  const lessons = lessonsOf(g.id).filter((l) => l.quiz);
  const total = quizTotal(g.id);
  const answers = [];
  let k = 0;
  const box = el("div", { class: "quiz-box", "aria-live": "polite" });
  const segs = el("div", { class: "progress", "aria-hidden": "true" }, lessons.map(() => el("span", { class: "seg" })));
  main.append(el("div", { class: `page quiz-page ${tone(g)}` }, [
    el("p", { class: "crumbs" }, [el("a", { href: "#/" }, t("home")), el("span", { "aria-hidden": "true" }, " / "), el("a", { href: `#/g/${g.id}` }, [el("span", { class: "dot", "aria-hidden": "true" }), g.title])]),
    el("h1", {}, t("quizTitle", g.title)), el("p", { class: "lead" }, t("quizLead", total)), segs, box,
  ]));
  const paint = () => segs.querySelectorAll(".seg").forEach((s, j) => {
    s.classList.toggle("seen", j < answers.length);
    s.classList.toggle("now", j === k);
  });
  function ask() {
    clear(box);
    paint();
    const lesson = lessons[k];
    const next = el("button", { type: "button", hidden: true }, [k + 1 < total ? t("next") : t("seeResult"), icon("arrow")]);
    next.addEventListener("click", () => { k += 1; if (k < total) ask(); else result(); });
    box.append(
      el("p", { class: "q-meta" }, [el("b", {}, t("questionOf", k + 1, total)), " · ", `${t("fromLesson")}: `, el("a", { href: `#/l/${lesson.id}` }, lesson.title)]),
      questionBlock(lesson.quiz, { onAnswer: (ok) => { answers[k] = { lesson, ok }; next.hidden = false; next.focus({ preventScroll: true }); } }),
      next,
    );
    box.querySelector(".answer")?.focus({ preventScroll: true });
  }
  function result() {
    clear(box);
    paint();
    segs.querySelectorAll(".seg").forEach((s, j) => s.classList.add(answers[j]?.ok ? "right" : "wrong"));
    const score = answers.filter((a) => a.ok).length;
    const won = score >= passMark(total);
    const prev = state.store.quiz[g.id];
    if (!prev || score >= prev.score) state.store.quiz[g.id] = { score, total, date: new Date().toISOString().slice(0, 10) };
    if (won && !state.store.badges[g.id]) state.store.badges[g.id] = new Date().toISOString().slice(0, 10);
    save();
    const missed = answers.filter((a) => !a.ok);
    const k2 = state.course.groups.indexOf(g);
    const nextGroup = state.course.groups[k2 + 1];
    const retry = el("button", { type: "button", class: "ghost" }, t("retry"));
    retry.addEventListener("click", () => {
      answers.length = 0; k = 0;
      segs.querySelectorAll(".seg").forEach((s) => s.classList.remove("right", "wrong"));
      ask();
    });
    box.append(el("div", { class: `result${won ? " won" : ""}` }, [
      el("div", { class: `medal big${won ? " won" : ""}${won && !reducedMotion() ? " pop" : ""}`, "aria-hidden": "true" }, [icon("medal")]),
      el("h2", {}, won ? t("badgeWon") : t("score", score, total)),
      el("p", { class: "lead" }, won ? t("score", score, total) : t("almost")),
      missed.length ? el("ul", { class: "missed" }, missed.map((a) => el("li", {}, [el("a", { href: `#/l/${a.lesson.id}` }, [t("reviewLesson"), ": ", a.lesson.title])]))) : null,
      el("div", { class: "actions" }, [
        nextGroup && won ? el("a", { class: "button", href: `#/g/${nextGroup.id}` }, [nextGroup.title, icon("arrow")]) : null,
        !nextGroup && won ? el("a", { class: "button", href: "#/next" }, [t("nextTitle"), icon("arrow")]) : null,
        retry,
        el("a", { class: "button ghost", href: `#/g/${g.id}` }, t("backToModule")),
      ]),
    ]));
    live(`${t("score", score, total)}. ${won ? t("badgeWon") : t("almost")}`);
  }
  if (total) ask();
}

// --- Glossary ---------------------------------------------------------------------------------
export function renderGlossary(main, focus) {
  const sorted = [...state.glossary].sort((a, b) => a.term.localeCompare(b.term, state.lang, { sensitivity: "base" }));
  const filter = el("input", { id: "gloss-filter", type: "search", autocomplete: "off", placeholder: t("filter") });
  const list = el("dl", { class: "terms" });
  const none = el("p", { class: "muted", hidden: true }, t("noTerms"));
  const letters = el("nav", { class: "letters", "aria-label": t("glossaryTitle") });
  const seen = new Set();
  sorted.forEach((g) => {
    const id = `term-${slug(g.term)}`;
    const letter = g.term[0].toUpperCase();
    if (!seen.has(letter)) {
      seen.add(letter);
      const b = el("button", { type: "button", class: "pill" }, letter);
      b.addEventListener("click", () => document.getElementById(id)?.scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth", block: "start" }));
      letters.append(b);
    }
    const entry = el("div", { class: "entry", id }, [
      el("dt", {}, [g.term, g.aliases?.length ? el("span", { class: "aliases" }, g.aliases.join(" · ")) : null]),
      el("dd", {}, rich(g.def, { links: false })),
    ]);
    entry.dataset.search = `${g.term} ${(g.aliases || []).join(" ")} ${g.def}`.toLowerCase();
    list.append(entry);
  });
  filter.addEventListener("input", () => {
    const q = filter.value.trim().toLowerCase();
    let shown = 0;
    list.querySelectorAll(".entry").forEach((e) => { const on = !q || e.dataset.search.includes(q); e.hidden = !on; shown += on ? 1 : 0; });
    none.hidden = shown > 0;
  });
  main.append(el("div", { class: "page glossary" }, [
    el("header", { class: "page-head" }, [el("h1", {}, t("glossaryTitle")), el("p", { class: "lead" }, t("glossaryLead"))]),
    el("div", { class: "gloss-tools" }, [el("label", { class: "visually-hidden", for: "gloss-filter" }, t("filter")), filter, letters]),
    list, none,
  ]));
  if (focus) {
    const target = document.getElementById(`term-${focus}`);
    if (target) {
      target.classList.add("focus");
      requestAnimationFrame(() => target.scrollIntoView({ block: "center" }));
    }
  }
}

// --- Printable summary --------------------------------------------------------------------------
export function renderPrint(main) {
  const button = el("button", { type: "button" }, [icon("print"), t("print")]);
  button.addEventListener("click", () => window.print());
  const page = el("div", { class: "page print-view" }, [
    el("header", { class: "page-head" }, [el("h1", {}, t("printTitle")), el("p", { class: "lead" }, t("printLead")), button]),
  ]);
  state.course.groups.forEach((g) => {
    const section = el("section", { class: `print-group ${tone(g)}` }, [el("h2", {}, [el("span", { class: "dot", "aria-hidden": "true" }), g.title]), el("p", { class: "muted" }, g.summary)]);
    lessonsOf(g.id).forEach((l) => {
      const intro = l.slides.find((s) => s.type === "intro");
      section.append(el("article", { class: "print-lesson" }, [
        el("h3", {}, l.title),
        el("p", {}, rich(l.summary, { links: false })),
        intro ? el("p", {}, [el("b", {}, `${t("remember")} `), rich(intro.idea, { links: false })]) : null,
        l.try ? el("p", { class: "muted" }, [el("b", {}, `${t("printTry")} `), rich(l.try.task, { links: false })]) : null,
      ]));
    });
    page.append(section);
  });
  main.append(page);
}

// --- Next steps -------------------------------------------------------------------------------
export function renderNext(main) {
  const list = el("ol", { class: "next-steps" });
  t("nextSteps").forEach(([title, text, lesson]) => {
    list.append(el("li", {}, [
      el("h2", {}, title), el("p", {}, rich(text)),
      state.lessonById[lesson] ? el("a", { href: `#/l/${lesson}` }, [`${t("reviewLesson")}: ${state.lessonById[lesson].title}`, icon("arrow")]) : null,
    ]));
  });
  main.append(el("div", { class: "page next-page" }, [
    el("header", { class: "page-head" }, [el("h1", {}, t("nextTitle")), el("p", { class: "lead" }, t("nextLead"))]),
    list,
    el("p", {}, [el("a", { class: "button big", href: `${state.store.base.replace(/\/$/, "")}/orgs/`, target: "_blank", rel: "noopener noreferrer" }, [t("openApp"), icon("external")])]),
  ]));
}
