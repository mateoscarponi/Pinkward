/* Breakwater landing page. No dependencies and no network requests: everything here is local. */
(function () {
  "use strict";

  var doc = document;
  doc.documentElement.classList.add("js");
  var reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var wide = window.matchMedia("(min-width: 961px)");
  var hasIO = "IntersectionObserver" in window;

  function $(sel, ctx) { return (ctx || doc).querySelector(sel); }
  function $$(sel, ctx) { return Array.prototype.slice.call((ctx || doc).querySelectorAll(sel)); }
  function wait(fn, ms) { return window.setTimeout(fn, reduce ? 0 : ms); }
  function onView(el, fn, options) {
    if (!el) return;
    if (!hasIO) { fn(); return; }
    var io = new IntersectionObserver(function (entries) {
      if (entries.some(function (e) { return e.isIntersecting; })) { io.disconnect(); fn(); }
    }, options || { threshold: 0.3 });
    io.observe(el);
  }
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

  /* Count-up numbers -------------------------------------------------------------------------- */
  $$(".count").forEach(function (el) {
    var to = Number(el.getAttribute("data-to"));
    var pre = el.getAttribute("data-prefix") || "";
    var suf = el.getAttribute("data-suffix") || "";
    onView(el, function () {
      tween(1500, function (p) { el.textContent = pre + Math.round(to * p) + suf; });
    }, { threshold: 0.6 });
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
      vigs.forEach(function (v, k) { v.classList.toggle("is-active", k === i); });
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

  /* 3 · Platform demo: retest the VPN finding ----------------------------------------------- */
  (function demo() {
    var button = $("#retest");
    if (!button) return;
    var log = $("#probe-log");
    var done = false;
    var LINES = [
      ["retest", "#42 · level 2 · finding 17", ""],
      ["guard ", "192.0.2.10:443 ", "allowed", "t-ok"],
      ["answer", "192.0.2.10:443 ", "open", ""],
      ["check ", "admin page ", "no longer public", "t-ok"],
      ["check ", "CVE-2024-21762 ", "fixed version", "t-ok"],
      ["result", "", "VERIFIED FIXED · proof saved", "t-ok"]
    ];
    var BEFORE = [92, 90, 88, 84, 80, 76, 73, 69, 66, 62, 58, 54];
    var AFTER_RISK = 29;
    var AFTER = 74;
    var CIRC = 213.63;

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
        if (parts[3]) b.className = parts[3];
        b.textContent = parts[2];
        li.appendChild(b);
      }
      return li;
    }
    function y(v) { return (130 - v).toFixed(1); }
    function trend(p) {
      var n = BEFORE.length + 1;
      var points = [];
      for (var k = 0; k < n; k++) {
        var xOld = k < n - 1 ? (k * 320) / (n - 2) : 320;
        var xNew = (k * 320) / (n - 1);
        var x = xOld + (xNew - xOld) * p;
        var v = k < n - 1 ? BEFORE[k] : 54 + (AFTER_RISK - 54) * p;
        points.push([x.toFixed(1), y(v)]);
      }
      var d = "M" + points.map(function (q) { return q.join(" "); }).join(" L");
      $("#trend-line").setAttribute("d", d);
      $("#trend-area").setAttribute("d", d + " L320 130 L0 130 Z");
      var last = points[points.length - 1];
      $("#trend-dot").setAttribute("cx", last[0]);
      $("#trend-dot").setAttribute("cy", last[1]);
    }
    function finish() {
      done = true;
      button.classList.add("is-done");
      button.disabled = false;
      $("#retest-label").textContent = "Verified fixed";
      ["#vpn-sev", "#drawer-sev"].forEach(function (sel) {
        var el = $(sel);
        el.className = "sev sev-ok";
        el.textContent = "Fixed";
      });
      var status = $("#vpn-status");
      status.classList.add("is-fixed");
      status.lastChild.textContent = "Verified";
      $("#open-count").textContent = "5";
      $("#imm-count").textContent = "0 immediate";
      $("#stack-imm").classList.add("is-gone");
      $("#score-parts").textContent = "exposure 71 · checks 78 · detection 75";
      $("#trend-label").textContent = "last 13 weeks · from 92 to 29 points, lower is better";
      var ring = $("#ring-fg");
      ring.style.setProperty("stroke-dashoffset", (CIRC * (1 - AFTER / 100)).toFixed(2));
      ring.classList.add("is-up");
      $("#score").classList.add("is-up");
      $("#trend-dot").classList.add("is-up");
      tween(1100, function (p) {
        $("#score").textContent = String(Math.round(61 + (AFTER - 61) * p));
        trend(p);
      });
      $("#retest-status").textContent = "Verified fixed. The security score rose from 61 to 74.";
    }
    button.addEventListener("click", function () {
      if (done || button.disabled) return;
      button.disabled = true;
      $("#retest-label").textContent = "Retesting…";
      log.textContent = "";
      LINES.forEach(function (parts, i) {
        wait(function () {
          log.appendChild(line(parts));
          if (i === LINES.length - 1) finish();
        }, 480 * (i + 1));
      });
    });
  })();

  /* 4 · Safe by design: level picker ---------------------------------------------------------- */
  (function levels() {
    var picker = $("#level-picker");
    if (!picker) return;
    var LEVELS = [
      {
        name: "Level 0 · Passive",
        desc: "Only reads public records and the reports you import. Nothing a normal visitor wouldn't do.",
        sends: ["Look-ups in public records", "Reports you import", "Checks of your mail and web settings"],
        needs: ["A domain or range proven yours"]
      },
      {
        name: "Level 1 · Safe active",
        desc: "Knocks on the usual doors and notes what answers, plus one normal web request per site.",
        sends: ["Connects to the usual service ports", "Reads what each service says, sends nothing first", "One normal web request per site"],
        needs: ["A domain or range proven yours", "Rules signed by an administrator"]
      },
      {
        name: "Level 2 · Non-intrusive checks",
        desc: "Read-only checks that confirm a weakness without changing anything.",
        sends: ["Everything in level 1", "Checks for open databases and files left public", "An optional scanner, locked to one version, with risky checks off"],
        needs: ["A domain or range proven yours", "Rules signed by an administrator"]
      },
      {
        name: "Level 3 · Controlled simulation",
        desc: "One login attempt with login details you supply for your own system. Nothing is guessed and the details are never stored, so no account gets locked.",
        sends: ["Everything in level 2", "One login attempt with your own details, never a list", "One look at the usual admin page addresses"],
        needs: ["Rules signed by an administrator", "Approval by a second administrator"]
      }
    ];
    var buttons = $$("[role=radio]", picker);
    var bars = $$("#stairs i");
    function fill(list, items) {
      list.textContent = "";
      items.forEach(function (text) {
        var li = doc.createElement("li");
        li.textContent = text;
        list.appendChild(li);
      });
    }
    function select(level, focus) {
      var data = LEVELS[level];
      buttons.forEach(function (b, k) {
        var on = k === level;
        b.setAttribute("aria-checked", on ? "true" : "false");
        b.tabIndex = on ? 0 : -1;
        if (on && focus) b.focus();
      });
      bars.forEach(function (bar, k) { bar.classList.toggle("on", k <= level); });
      $("#level-name").textContent = data.name;
      $("#level-desc").textContent = data.desc;
      fill($("#level-sends"), data.sends);
      fill($("#level-needs"), data.needs);
    }
    buttons.forEach(function (b, k) {
      b.addEventListener("click", function () { select(k, false); });
      b.addEventListener("keydown", function (e) {
        var next = null;
        if (e.key === "ArrowRight" || e.key === "ArrowDown") next = (k + 1) % buttons.length;
        if (e.key === "ArrowLeft" || e.key === "ArrowUp") next = (k - 1 + buttons.length) % buttons.length;
        if (e.key === "Home") next = 0;
        if (e.key === "End") next = buttons.length - 1;
        if (next !== null) { e.preventDefault(); select(next, true); }
      });
    });
  })();

  /* SVG animations (SMIL) follow the reduced-motion preference. */
  if (reduce) {
    $$(".guard-svg").forEach(function (svg) {
      if (svg.pauseAnimations) { svg.setCurrentTime(2.2); svg.pauseAnimations(); }
    });
  }

  /* 5 · Detection drill timeline -------------------------------------------------------------- */
  (function drill() {
    var list = $("#timeline");
    if (!list) return;
    var items = $$("li", list);
    var clock = $("#drill-clock");
    var result = $("#drill-result");
    var card = $(".matrix-card");
    $$(".matrix li").forEach(function (li, k) { li.style.setProperty("--d", k * 45 + "ms"); });
    onView(card, function () { card.classList.add("is-in"); }, { threshold: 0.25 });
    function show(i) { items[i].classList.add("on"); }
    onView(list, function () {
      show(0);
      wait(function () { show(1); }, 700);
      wait(function () {
        tween(1900, function (p) {
          var s = Math.round(38 * p);
          clock.textContent = "00:" + (s < 10 ? "0" : "") + s;
        }, function () {
          show(2);
          wait(function () { show(3); clock.textContent = "00:39"; }, 600);
          wait(function () { result.classList.add("on"); }, 1000);
        });
      }, 1100);
    }, { threshold: 0.5 });
  })();

  /* 8 · Copy the quick start ------------------------------------------------------------------ */
  (function copy() {
    var button = $("#copy");
    if (!button) return;
    var label = $("#copy-label");
    var COMMANDS = "git clone <this repository> breakwater && cd breakwater\ncp .env.example .env\ndocker compose up --build\n";
    button.addEventListener("click", function () {
      function said(text) {
        label.textContent = text;
        window.setTimeout(function () { label.textContent = "Copy"; }, 1600);
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(COMMANDS).then(function () { said("Copied"); }, function () { said("Select and copy"); });
      } else {
        said("Select and copy");
      }
    });
  })();
})();
