/* Breakwater landing page. No dependencies and no network requests: everything here is local. */
(function () {
  "use strict";

  var doc = document;
  doc.documentElement.classList.add("js");
  /* Reduced motion, or the page's "Pause motion" switch (js/fx.js keeps it in localStorage). */
  var reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  try { reduce = reduce || window.localStorage.getItem("bw-calm") === "1"; } catch (e) { /* private mode */ }
  var wide = window.matchMedia("(min-width: 961px)");
  var hasIO = "IntersectionObserver" in window;

  function $(sel, ctx) { return (ctx || doc).querySelector(sel); }
  function $$(sel, ctx) { return Array.prototype.slice.call((ctx || doc).querySelectorAll(sel)); }
  function wait(fn, ms) { return window.setTimeout(fn, reduce ? 0 : ms); }
  /* Animate with requestAnimationFrame, and always land on the final value with a timer:
     animation frames pause in background tabs. */
  function tween(duration, step, done) {
    var start = null;
    var finished = false;
    function end() { if (finished) return; finished = true; step(1); if (done) done(); }
    if (reduce) { end(); return; }
    function frame(ts) {
      if (finished) return;
      if (start === null) start = ts;
      var p = Math.min(1, (ts - start) / duration);
      step(1 - Math.pow(1 - p, 3));
      if (p < 1) window.requestAnimationFrame(frame); else end();
    }
    window.requestAnimationFrame(frame);
    window.setTimeout(end, duration + 250);
  }

  /* Repository references --------------------------------------------------------------------
     While the repository is private there is no public address, so every reference to a file in it
     is plain text (<span data-repo-path>). When <meta name="repository"> holds a GitHub address, or
     the page is served from GitHub Pages, each one becomes a real link. Nothing links nowhere. */
  (function repositoryLinks() {
    var meta = $('meta[name="repository"]');
    var repo = meta && meta.content ? meta.content.replace(/\/$/, "") : "";
    var match = /^([a-z0-9-]+)\.github\.io$/i.exec(window.location.hostname);
    if (!repo && match) {
      var first = window.location.pathname.split("/").filter(Boolean)[0];
      repo = "https://github.com/" + match[1] + "/" + (first || match[1] + ".github.io");
    }
    if (!/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+$/.test(repo)) return;
    doc.documentElement.classList.add("has-repo");
    $$("[data-repo-path], [data-repo-link]").forEach(function (el) {
      var path = el.getAttribute("data-repo-path");
      var a = doc.createElement("a");
      a.className = el.className;
      a.href = path === null ? repo : repo + (/\/$/.test(path) ? "/tree/main/" : "/blob/main/") + path.replace(/\/$/, "");
      a.rel = "noopener noreferrer";
      while (el.firstChild) a.appendChild(el.firstChild);
      el.parentNode.replaceChild(a, el);
    });
    $$("[data-repo-url]").forEach(function (el) { el.textContent = repo + ".git"; });
  })();

  /* Tutorial links ---------------------------------------------------------------------------
     Published, the tutorial sits next to this page (tutorial/). Opened from a copy of the
     repository, the page is in site/ and the tutorial one folder up, so the links follow it. */
  (function tutorialLinks() {
    var fromRepo = window.location.protocol === "file:" || /\/site\/(index\.html)?$/.test(window.location.pathname);
    if (!fromRepo) return;
    var target = window.location.protocol === "file:" ? "../tutorial/index.html" : "../tutorial/";
    $$("[data-tutorial-link]").forEach(function (a) { a.setAttribute("href", target); });
  })();

  /* Navigation ------------------------------------------------------------------------------- */
  (function navigation() {
    var nav = $("#nav");
    var toggle = $("#nav-toggle");
    var links = $("#nav-links");
    function onScroll() { nav.classList.toggle("is-scrolled", window.scrollY > 8); }
    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
    function close() { links.classList.remove("is-open"); toggle.setAttribute("aria-expanded", "false"); }
    toggle.addEventListener("click", function () {
      var open = links.classList.toggle("is-open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
    $$("a", links).forEach(function (a) { a.addEventListener("click", close); });
    doc.addEventListener("keydown", function (e) { if (e.key === "Escape") close(); });
  })();

  /* Scroll reveal with a small stagger between siblings --------------------------------------- */
  (function reveal() {
    var items = $$("[data-reveal]");
    items.forEach(function (el) {
      var siblings = $$(":scope > [data-reveal]", el.parentElement);
      el.style.setProperty("--d", Math.min(siblings.indexOf(el), 3) * 40 + "ms");
    });
    if (reduce || !hasIO) { items.forEach(function (el) { el.classList.add("is-in"); }); return; }
    /* Whatever is already on screen shows at once, even if the observer is delayed. */
    items.forEach(function (el) {
      if (el.getBoundingClientRect().top < window.innerHeight * 0.94) el.classList.add("is-in");
    });
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) { e.target.classList.add("is-in"); io.unobserve(e.target); }
      });
    }, { threshold: 0.12, rootMargin: "0px 0px -6% 0px" });
    items.forEach(function (el) { io.observe(el); });
  })();

  /* Spotlight cards --------------------------------------------------------------------------- */
  $$(".spot").forEach(function (card) {
    card.addEventListener("pointermove", function (e) {
      var r = card.getBoundingClientRect();
      card.style.setProperty("--mx", e.clientX - r.left + "px");
      card.style.setProperty("--my", e.clientY - r.top + "px");
    });
  });

  /* First screen: one problem goes from Found to Verified fixed ---------------------------------
     The page is written in its final state. With motion allowed, the trail replays once: earlier
     steps stay readable (only dimmed), so nothing is ever hidden. */
  (function proofCard() {
    var card = $("#proof-card");
    if (!card || reduce) return;
    var items = $$("#pc-trail li");
    var state = $("#pc-state");
    var label = $("#pc-state-label");
    state.setAttribute("aria-hidden", "true");
    items.forEach(function (li, k) { if (k > 0) li.classList.remove("is-on"); });
    state.classList.remove("is-fixed");
    label.textContent = "Open";
    items.forEach(function (li, k) {
      if (k === 0) return;
      window.setTimeout(function () {
        li.classList.add("is-on");
        if (k === items.length - 1) {
          state.classList.add("is-fixed", "is-new");
          label.textContent = "Verified fixed";
          state.removeAttribute("aria-hidden");
        }
      }, 700 + k * 650);
    });
  })();

  /* Tabs: [data-tabs] holds a role="tablist" and its panels -------------------------------------
     Roving tabindex; arrow keys, Home and End move between tabs. Without JavaScript the tab row stays
     hidden (CSS) and every panel is shown. */
  (function tabs() {
    $$("[data-tabs]").forEach(function (box) {
      var list = $("[role=tablist]", box);
      if (!list) return;
      var tabs = $$("[role=tab]", list);
      var panels = tabs.map(function (t) { return doc.getElementById(t.getAttribute("aria-controls")); });
      function select(i, focus) {
        tabs.forEach(function (t, k) {
          var on = k === i;
          t.setAttribute("aria-selected", on ? "true" : "false");
          t.tabIndex = on ? 0 : -1;
          panels[k].hidden = !on;
        });
        if (focus) tabs[i].focus();
        if (list.scrollWidth > list.clientWidth) {
          list.scrollTo({ left: tabs[i].offsetLeft - 20, behavior: reduce ? "auto" : "smooth" });
        }
        box.dispatchEvent(new CustomEvent("tabchange", { detail: { index: i } }));
      }
      tabs.forEach(function (t, k) {
        t.addEventListener("click", function () { select(k, false); });
        t.addEventListener("keydown", function (e) {
          var next = null;
          if (e.key === "ArrowRight") next = (k + 1) % tabs.length;
          if (e.key === "ArrowLeft") next = (k - 1 + tabs.length) % tabs.length;
          if (e.key === "Home") next = 0;
          if (e.key === "End") next = tabs.length - 1;
          if (next !== null) { e.preventDefault(); select(next, true); }
        });
      });
      var start = 0;
      tabs.forEach(function (t, k) { if (t.getAttribute("aria-selected") === "true") start = k; });
      select(start, false);
    });
  })();

  /* 2 · How it works: scroll-driven steps with a sticky visual -------------------------------- */
  (function story() {
    var steps = $$("#steps .step");
    if (!steps.length) return;
    var vigs = $$(".vig");
    var dots = $$(".rail-dots li");
    var chip = $("#rail-chip");
    var fill = $("#rail-fill");
    var current = 0;

    function positionChip() {
      var rail = chip.parentElement;
      var width = rail.clientWidth;
      var x = 6 + (width - 12) * (current / (steps.length - 1));
      var left = Math.max(0, Math.min(width - chip.offsetWidth, x - chip.offsetWidth / 2));
      chip.style.setProperty("--chip-x", Math.round(left) + "px");
    }
    function setStep(i) {
      if (i < 0) return;
      current = i;
      steps.forEach(function (s, k) {
        s.classList.toggle("is-active", k === i);
        var b = $(".step-btn", s);
        if (k === i) b.setAttribute("aria-current", "step"); else b.removeAttribute("aria-current");
      });
      vigs.forEach(function (v, k) { v.classList.toggle("is-active", k === i); v.inert = k !== i; });
      dots.forEach(function (d, k) { d.classList.toggle("on", k <= i); });
      fill.style.setProperty("width", (i / (steps.length - 1)) * 100 + "%");
      chip.classList.toggle("is-done", i === steps.length - 1);
      positionChip();
    }
    steps.forEach(function (s, i) {
      $(".step-btn", s).addEventListener("click", function () { setStep(i); });
    });
    window.addEventListener("resize", positionChip);
    setStep(0);
    if (hasIO) {
      var io = new IntersectionObserver(function (entries) {
        if (!wide.matches) return;
        entries.forEach(function (e) { if (e.isIntersecting) setStep(steps.indexOf(e.target)); });
      }, { rootMargin: "-42% 0px -50% 0px" });
      steps.forEach(function (s) { io.observe(s); });
    }
  })();

  /* 5 · Live demo: pick a problem, retest it, watch it close ------------------------------------
     The three numbered steps tick as the visitor acts. The score is an example: exposure starts at
     100 and loses 25 points per open Immediate problem, 10 per Urgent and 3 per Planned, and it
     counts for half of the score (settings 78 and alarms 75 make up the rest), as in the app. */
  (function demo() {
    var app = $("#demo-app");
    if (!app) return;
    var rows = $$(".d-row", app);
    var detail = $("#demo-detail");
    var button = $("#retest");
    var label = $("#retest-label");
    var log = $("#probe-log");
    var result = $("#dd-result");
    var reset = $("#demo-reset");
    var status = $("#demo-status");
    var steps = $$("#demo-steps li");
    var narrow = window.matchMedia("(max-width: 640px)");
    var homeOfDetail = detail.parentNode;
    var CIRC = 213.63;
    var WEIGHT = { imm: 25, urg: 10, pla: 3 };
    var SEV = { imm: ["sev-imm", "Immediate"], urg: ["sev-urg", "Urgent"], pla: ["sev-pla", "Planned"] };
    var fixed = {};
    var busy = false;
    var current = rows[0];
    var shownScore = score();

    function score() {
      var exposure = 100;
      rows.forEach(function (r) { if (!fixed[r.dataset.id]) exposure -= WEIGHT[r.dataset.sev]; });
      return Math.round(0.5 * Math.max(0, exposure) + 0.3 * 78 + 0.2 * 75);
    }
    function step(n) {
      steps.forEach(function (li, k) {
        li.classList.toggle("is-done", k < n);
        li.classList.toggle("is-current", k === n);
      });
    }
    function place() {
      var target = narrow.matches ? current.parentNode : homeOfDetail;
      if (detail.parentNode !== target) target.appendChild(detail);
    }
    function show(row, keepLog) {
      current = row;
      rows.forEach(function (r) { r.setAttribute("aria-pressed", r === row ? "true" : "false"); });
      var d = row.dataset;
      var done = !!fixed[d.id];
      var sev = $("#dd-sev");
      sev.className = "sev " + (done ? "sev-ok" : SEV[d.sev][0]);
      sev.textContent = done ? "Fixed" : SEV[d.sev][1];
      $("#dd-id").textContent = "finding " + d.id;
      $("#dd-title").textContent = d.title;
      $("#dd-where").textContent = d.where;
      $("#dd-why").textContent = d.why;
      $("#dd-fix").textContent = d.fix;
      if (!keepLog) log.textContent = "";
      button.classList.toggle("is-done", done);
      button.disabled = false;
      label.textContent = done ? "Verified fixed" : "Retest this finding";
      result.classList.toggle("is-done", done);
      $("#dd-before").textContent = "Open";
      $("#dd-after").textContent = done ? "Verified fixed" : "Retest to find out";
      place();
    }
    function line(parts) {
      var li = doc.createElement("li");
      li.className = "appear";
      var a = doc.createElement("span");
      a.className = "t-dim";
      a.textContent = parts[0] + " ";
      li.appendChild(a);
      li.appendChild(doc.createTextNode(parts[1]));
      if (parts[2]) {
        var b = doc.createElement("span");
        b.className = parts[3] || "";
        b.textContent = parts[2];
        li.appendChild(b);
      }
      return li;
    }
    function setScore(to) {
      var from = shownScore;
      shownScore = to;
      var ring = $("#ring-fg");
      ring.style.setProperty("stroke-dashoffset", (CIRC * (1 - to / 100)).toFixed(2));
      ring.classList.toggle("is-up", to > 64);
      $("#score").classList.toggle("is-up", to > 64);
      tween(900, function (p) { $("#score").textContent = String(Math.round(from + (to - from) * p)); });
      var open = rows.filter(function (r) { return !fixed[r.dataset.id]; });
      $("#open-count").textContent = String(open.length);
      $("#imm-count").textContent = String(open.filter(function (r) { return r.dataset.sev === "imm"; }).length);
    }
    function finish(row) {
      var d = row.dataset;
      fixed[d.id] = true;
      busy = false;
      var before = score();
      var s = $(".status", row);
      s.classList.add("is-fixed");
      $(".d-s", row).textContent = "Verified fixed";
      if (row === current) {
        show(row, true);
        if (window.fxStamp) window.fxStamp($(".dd-now", result));
      }
      var was = shownScore;
      setScore(before);
      reset.hidden = false;
      step(3);
      status.textContent = d.title + ": verified fixed. The example security score rose from " + was + " to " + before + ".";
    }

    rows.forEach(function (row) {
      row.addEventListener("click", function () {
        if (busy) return;
        show(row);
        step(fixed[row.dataset.id] ? 3 : 1);
      });
    });
    button.addEventListener("click", function () {
      var row = current;
      var d = row.dataset;
      if (busy || fixed[d.id]) return;
      busy = true;
      step(2);
      button.disabled = true;
      label.textContent = "Retesting…";
      status.textContent = "Retesting " + d.title + ".";
      log.textContent = "";
      var LINES = [
        ["retest", "finding " + d.id + " · same check, same address", ""],
        ["guard ", d.where + " ", "allowed, yours", "t-ok"],
        ["check ", d.check + " ", "", ""],
        ["result", "", "Verified fixed · proof saved", "t-ok"]
      ];
      LINES.forEach(function (parts, i) {
        wait(function () {
          if (row === current) log.appendChild(line(parts));
          if (i === LINES.length - 1) finish(row);
        }, 520 * (i + 1));
      });
    });
    reset.addEventListener("click", function () {
      if (busy) return;
      fixed = {};
      rows.forEach(function (r) {
        $(".status", r).classList.remove("is-fixed");
        $(".d-s", r).textContent = "Open";
      });
      setScore(score());
      reset.hidden = true;
      show(rows[0]);
      step(0);
      status.textContent = "The demo is back to the start.";
      rows[0].focus();
    });
    narrow.addEventListener("change", place);
    show(rows[0]);
  })();

  /* Questions: on small screens only the first answer starts open, and the comparison starts with
     its key rows (what it looks at, proof of ownership, honest limits) and a button for the rest. */
  (function shorter() {
    if (!window.matchMedia("(max-width: 640px)").matches) return;
    $$(".faq details[open]").slice(1).forEach(function (d) { d.open = false; });
    var wrap = $(".cmp-wrap");
    if (!wrap) return;
    var more = doc.createElement("button");
    more.type = "button";
    more.className = "cmp-more";
    more.setAttribute("aria-controls", "cmp");
    function label() {
      var short = wrap.classList.contains("is-short");
      more.setAttribute("aria-expanded", short ? "false" : "true");
      more.textContent = short ? "Show all 8 rows" : "Show fewer rows";
    }
    wrap.classList.add("is-short");
    wrap.parentNode.insertBefore(more, wrap.nextSibling);
    more.addEventListener("click", function () { wrap.classList.toggle("is-short"); label(); });
    label();
  })();

  /* Copy buttons: each copies its own command ------------------------------------------------ */
  (function copy() {
    var status = $("#copy-status");
    $$("[data-copy]").forEach(function (button) {
      var label = button.querySelector("span");
      button.addEventListener("click", function () {
        var source = doc.getElementById(button.getAttribute("data-copy"));
        var text = source ? source.querySelector(".cmd-text").textContent : "";
        function said(message) {
          label.textContent = message;
          if (status) status.textContent = message;
          window.setTimeout(function () { label.textContent = "Copy"; }, 1600);
        }
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(function () { said("Copied"); }, function () { said("Select and copy"); });
        } else {
          said("Select and copy");
        }
      });
    });
  })();
})();
