/* Breakwater landing page: effects. No dependencies and no network requests.

   How an effect works
   - The HTML is written in the effect's final, complete state: without JavaScript the page reads
     the same, and nothing ever starts invisible (a start state may dim things, never hide them).
   - Register one module per effect:
       FX.register("name", { root: "#css-selector", init, reset, play, finish })
         init(root)       once at start: wire clicks, keys and inputs. Optional.
         reset(root)      the start state of the animation. Called before play.
         play(root, t)    runs ONCE, the first time at least a third of root is on screen.
                          Schedule with t.after(ms, fn) and t.frame(fn) (cancelled for you) and end
                          with t.done(). Keep it near 5 s: after 6 s the engine finishes it anyway.
         finish(root)     the complete final state at once, without motion.
       An effect without play only answers the visitor or the scroll; it needs init alone.
   - The root carries data-state: "idle" (waiting, start state), "playing", "done". CSS keys the
     start state on [data-state="idle"] and [data-state="playing"], so with no attribute (no
     JavaScript) or "done" the final state shows.
   - FX.finish("name") ends an effect at once: call it when the visitor acts on it mid-play.

   Calm mode
   - On with prefers-reduced-motion, or with the page's "Pause motion" switch in the header
     (saved in localStorage as "bw-calm"). <html> gets the class "fx-calm": fx.css turns every
     animation and transition off, every effect is finished, play never runs, and FX.calm() is
     true. FX.onCalm(fn) calls fn(isCalm) whenever it changes. */
var FX = (function () {
  "use strict";

  var doc = document;
  var html = doc.documentElement;
  var KEY = "bw-calm";
  var mq = window.matchMedia("(prefers-reduced-motion: reduce)");
  var list = [];
  var byName = {};
  var hooks = [];
  var paused = false;
  var started = false;
  try { paused = window.localStorage.getItem(KEY) === "1"; } catch (e) { paused = false; }

  function calm() { return paused || mq.matches; }
  function setState(e, s) { e.el.setAttribute("data-state", s); }
  function clear(e) {
    e.timers.forEach(function (t) { if (t[0]) window.cancelAnimationFrame(t[1]); else window.clearTimeout(t[1]); });
    e.timers = [];
  }
  function finish(name) {
    var e = byName[name];
    if (!e || !e.el) return;
    clear(e);
    if (e.finish) e.finish(e.el);
    if (e.play) setState(e, "done");
  }
  function play(e) {
    if (calm()) { finish(e.name); return; }
    clear(e);
    if (e.reset) e.reset(e.el);
    setState(e, "playing");
    var t = {
      after: function (ms, fn) { var id = window.setTimeout(fn, ms); e.timers.push([0, id]); return id; },
      frame: function (fn) { var id = window.requestAnimationFrame(fn); e.timers.push([1, id]); return id; },
      done: function () { finish(e.name); }
    };
    e.timers.push([0, window.setTimeout(function () { finish(e.name); }, 6000)]);
    e.play(e.el, t);
  }
  function applyCalm() {
    var on = calm();
    html.classList.toggle("fx-calm", on);
    if (on) list.forEach(function (e) { if (e.el && e.play) finish(e.name); });
    hooks.forEach(function (fn) { fn(on); });
  }
  function setup(e) {
    e.el = e.root ? doc.querySelector(e.root) : null;
    e.timers = [];
    if (!e.el) return;
    if (e.init) e.init(e.el);
    if (!e.play) return;
    if (calm() || !("IntersectionObserver" in window)) { finish(e.name); return; }
    if (e.reset) e.reset(e.el);
    setState(e, "idle");
    var io = new IntersectionObserver(function (entries) {
      if (!entries.some(function (x) { return x.isIntersecting; })) return;
      io.disconnect();
      if (e.el.getAttribute("data-state") === "idle") play(e);
    }, { threshold: 0.33 });
    io.observe(e.el);
  }

  /* The "Pause motion" switch in the header. */
  function pauseSwitch() {
    var button = doc.getElementById("fx-pause");
    var status = doc.getElementById("fx-pause-status");
    if (!button) return;
    function show() { button.setAttribute("aria-pressed", calm() ? "true" : "false"); }
    button.addEventListener("click", function () {
      paused = !calm();
      try { window.localStorage.setItem(KEY, paused ? "1" : "0"); } catch (e) { /* private mode */ }
      applyCalm();
      show();
      if (status) {
        status.textContent = calm()
          ? "Motion paused. Every animation shows its final state."
          : mq.matches ? "Your system asks for reduced motion, so motion stays paused." : "Motion is on.";
      }
    });
    show();
  }

  return {
    register: function (name, fx) {
      fx.name = name;
      list.push(fx);
      byName[name] = fx;
      if (started) setup(fx);
    },
    start: function () {
      started = true;
      html.classList.toggle("fx-calm", calm());
      list.forEach(setup);
      pauseSwitch();
      applyCalm();
      if (mq.addEventListener) mq.addEventListener("change", applyCalm);
    },
    calm: calm,
    finish: finish,
    onCalm: function (fn) { hooks.push(fn); }
  };
})();

/* Small helpers shared by the effects. */
var fxq = function (sel, ctx) { return (ctx || document).querySelector(sel); };
var fxqa = function (sel, ctx) { return Array.prototype.slice.call((ctx || document).querySelectorAll(sel)); };
var fxNum = function (n) { return Math.round(n).toLocaleString("en-US"); };
/* Count an element up to its final number on the effect's timeline. */
function fxCount(el, to, ms, t) {
  var start = null;
  function step(now) {
    if (start === null) start = now;
    var p = Math.min(1, (now - start) / ms);
    el.textContent = fxNum(to * (1 - Math.pow(1 - p, 3)));
    if (p < 1) t.frame(step);
  }
  t.frame(step);
}

/* Existing motion on the page follows calm mode too: the looping guard drawing in the safety band
   stops on its clearest frame. */
FX.onCalm(function (on) {
  fxqa(".guard-svg").forEach(function (svg) {
    if (!svg.pauseAnimations) return;
    if (on) { svg.setCurrentTime(2.2); svg.pauseAnimations(); } else svg.unpauseAnimations();
  });
});

/* 6 · A lit path from seen to proven -------------------------------------------------------------
   Under the header, a thin line fills with the real scroll position, a dot lights as each section
   of the menu is passed, and the menu marks the section on screen. It only answers the scroll. */
FX.register("path", {
  root: "#nav",
  init: function (nav) {
    var fill = fxq(".fx-path-fill", nav);
    var track = fxq(".fx-path", nav);
    var links = fxqa("#nav-links a[href^='#']");
    var targets = links.map(function (a) { return document.getElementById(a.getAttribute("href").slice(1)); });
    var dots = [];
    var height = 0;
    targets.forEach(function () {
      var d = document.createElement("span");
      d.className = "fx-path-dot";
      track.appendChild(d);
      dots.push(d);
    });
    function measure() {
      height = document.documentElement.scrollHeight;
      var range = Math.max(1, height - window.innerHeight);
      targets.forEach(function (s, k) {
        var at = s ? Math.min(1, Math.max(0, (s.getBoundingClientRect().top + window.scrollY - 90) / range)) : 0;
        dots[k].style.setProperty("left", (at * 100).toFixed(2) + "%");
        dots[k].dataset.at = at;
      });
    }
    function update() {
      if (document.documentElement.scrollHeight !== height) measure();
      var range = Math.max(1, height - window.innerHeight);
      var p = Math.min(1, Math.max(0, window.scrollY / range));
      fill.style.setProperty("transform", "scaleX(" + p.toFixed(4) + ")");
      dots.forEach(function (d) { d.classList.toggle("is-lit", p + 0.002 >= +d.dataset.at); });
      var probe = window.innerHeight * 0.35;
      links.forEach(function (a, k) {
        var s = targets[k];
        var r = s && s.getBoundingClientRect();
        if (r && r.top <= probe && r.bottom > probe) a.setAttribute("aria-current", "true");
        else a.removeAttribute("aria-current");
      });
    }
    var queued = false;
    function onScroll() {
      if (queued) return;
      queued = true;
      window.requestAnimationFrame(function () { queued = false; update(); });
    }
    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", function () { measure(); onScroll(); });
    window.addEventListener("load", function () { measure(); update(); });
    measure();
    update();
  }
});

/* 3 · Three counts under the headline climb once ------------------------------------------------ */
FX.register("counts", {
  root: "#fx-stats",
  reset: function (r) { fxqa(".fx-stat-n", r).forEach(function (n) { n.textContent = "0"; }); },
  play: function (r, t) {
    fxqa(".fx-stat-n", r).forEach(function (n, i) {
      t.after(200 + i * 220, function () { fxCount(n, +n.dataset.to, 1100, t); });
    });
    t.after(1900, t.done);
  },
  finish: function (r) { fxqa(".fx-stat-n", r).forEach(function (n) { n.textContent = n.dataset.to; }); }
});

/* 7 · A preview of the demo on the main button -------------------------------------------------
   Pointing at or keyboard-focusing the main button opens a small preview beside it; on a phone the
   "Preview the demo" link opens it. It never covers the button or delays the click, and Escape,
   leaving or clicking elsewhere closes it. */
FX.register("preview", {
  root: "#fx-cta",
  init: function (cta) {
    var go = fxq("#fx-go");
    var box = fxq("#fx-preview");
    var peek = fxq("#fx-peek");
    var hover = window.matchMedia("(hover: hover) and (pointer: fine)");
    var how = "";
    var timers = [];
    function stop() { timers.forEach(window.clearTimeout); timers = []; }
    function open(by) {
      stop();
      if (!box.hidden) { if (by === "peek") how = by; peek.setAttribute("aria-expanded", "true"); return; }
      how = by;
      box.hidden = false;
      peek.setAttribute("aria-expanded", "true");
      if (FX.calm()) { box.dataset.s = "3"; return; }
      box.dataset.s = "1";
      timers.push(window.setTimeout(function () { box.dataset.s = "2"; }, 900));
      timers.push(window.setTimeout(function () { box.dataset.s = "3"; }, 1900));
    }
    function close() {
      stop();
      box.hidden = true;
      box.dataset.s = "3";
      how = "";
      peek.setAttribute("aria-expanded", "false");
    }
    function later() { stop(); timers.push(window.setTimeout(close, 220)); }
    go.addEventListener("mouseenter", function () { if (hover.matches) open("hover"); });
    go.addEventListener("mouseleave", function () { if (how === "hover") later(); });
    box.addEventListener("mouseenter", function () { if (how === "hover") stop(); });
    box.addEventListener("mouseleave", function () { if (how === "hover") later(); });
    go.addEventListener("focus", function () { if (go.matches(":focus-visible")) open("focus"); });
    go.addEventListener("blur", function () { if (how === "focus") close(); });
    go.addEventListener("click", function () { if (how !== "peek") close(); });
    peek.addEventListener("click", function () { if (box.hidden || how !== "peek") open("peek"); else close(); });
    document.addEventListener("keydown", function (e) {
      if (e.key !== "Escape" || box.hidden) return;
      var back = how === "peek";
      close();
      if (back) peek.focus();
    });
    document.addEventListener("click", function (e) {
      if (!box.hidden && how === "peek" && !box.contains(e.target) && e.target !== peek) close();
    });
  }
});

/* 4 · Every claim, with its file -----------------------------------------------------------------
   Each claim in the strip checks itself in turn; selecting one (click, tap, Enter, or pointing with
   a mouse) shows the file in the repository that backs it. The file names become links once the
   repository address is known (site.js). */
FX.register("claims", {
  root: "#fx-claims",
  init: function (r) {
    var buttons = fxqa(".fx-claim", r);
    var src = fxq(".fx-src", r);
    var status = fxq("#fx-src-status");
    var hover = window.matchMedia("(hover: hover) and (pointer: fine)");
    function select(b) {
      buttons.forEach(function (x) {
        var on = x === b;
        x.setAttribute("aria-expanded", on ? "true" : "false");
        document.getElementById(x.getAttribute("aria-controls")).classList.toggle("is-on", on);
      });
      src.classList.toggle("has", !!b);
      if (b && status) {
        var panel = document.getElementById(b.getAttribute("aria-controls"));
        status.textContent = b.textContent + ": " + fxq(".fx-src-file", panel).textContent;
      }
    }
    buttons.forEach(function (b) {
      b.addEventListener("click", function () { select(b.getAttribute("aria-expanded") === "true" ? null : b); });
      b.addEventListener("mouseenter", function () { if (hover.matches) select(b); });
      b.addEventListener("keydown", function (e) { if (e.key === "Escape") select(null); });
    });
  },
  reset: function (r) { fxqa(".fx-claim", r).forEach(function (b) { b.classList.remove("is-ok"); }); },
  play: function (r, t) {
    fxqa(".fx-claim", r).forEach(function (b, i) { t.after(250 + i * 380, function () { b.classList.add("is-ok"); }); });
    t.after(2700, t.done);
  },
  finish: function (r) { fxqa(".fx-claim", r).forEach(function (b) { b.classList.add("is-ok"); }); }
});

/* 5 · One company, followed down the page: the sketch draws itself and its systems light up ---- */
FX.register("sketch", {
  root: "#fx-sketch",
  reset: function (r) { r.classList.remove("is-drawn"); fxqa(".fx-sk-m", r).forEach(function (m) { m.classList.remove("on"); }); },
  play: function (r, t) {
    t.after(60, function () { r.classList.add("is-drawn"); });
    fxqa(".fx-sk-m", r).forEach(function (m, i) { t.after(1300 + i * 420, function () { m.classList.add("on"); }); });
    t.after(4300, t.done);
  },
  finish: function (r) { r.classList.add("is-drawn"); fxqa(".fx-sk-m", r).forEach(function (m) { m.classList.add("on"); }); }
});

/* 1 · What the internet sees unfolds from one domain, with the same numbers as the sketch ----- */
(function () {
  var END = { names: 12, addr: 5, cand: 3 };
  function counts(r, c) { Object.keys(c).forEach(function (k) { fxq('[data-c="' + k + '"]', r).textContent = c[k]; }); }
  FX.register("map", {
    root: "#fx-map",
    reset: function (r) {
      fxqa(".fx-node, .fx-cands li", r).forEach(function (n) { n.classList.remove("on"); });
      counts(r, { names: 1, addr: 0, cand: 0 });
    },
    play: function (r, t) {
      var c = { names: 1, addr: 0, cand: 0 };
      fxqa(".fx-node", r).forEach(function (n, i) {
        t.after(1300 + i * 420, function () { n.classList.add("on"); c.names += +n.dataset.n; c.addr += +n.dataset.a; counts(r, c); });
      });
      fxqa(".fx-cands li", r).forEach(function (n, i) {
        t.after(4000 + i * 220, function () { n.classList.add("on"); c.cand += 1; counts(r, c); });
      });
      t.after(4800, function () {
        var s = fxq("#fx-map-status");
        if (s) s.textContent = "Map complete: 12 names, 5 addresses, 3 to confirm.";
        t.done();
      });
    },
    finish: function (r) { counts(r, END); }
  });
})();

/* 2 · Reads the record, sends nothing --------------------------------------------------------------
   A scanner sweeps all 256 addresses and its count climbs into the thousands; Breakwater reads
   public records, proves ownership, and connects once, to an address that is yours. */
FX.register("lanes", {
  root: "#fx-lanes",
  reset: function (r) {
    fxqa(".fx-lane-a .fx-grid i", r).forEach(function (c) { c.classList.remove("h"); });
    fxqa(".fx-lane-b .fx-log li", r).forEach(function (l) { l.classList.remove("on"); });
    fxq(".fx-lane-a .fx-lane-n b", r).textContent = "0";
    r.dataset.step = "0";
  },
  play: function (r, t) {
    var cells = fxqa(".fx-lane-a .fx-grid i", r);
    var count = fxq(".fx-lane-a .fx-lane-n b", r);
    var start = null, k = 0, hits = 0;
    function sweep(now) {
      if (start === null) start = now;
      var to = Math.min(256, Math.floor((now - start) / 2600 * 256));
      for (; k < to; k++) { cells[k].classList.add("h"); if (!cells[k].classList.contains("m")) hits++; }
      count.textContent = fxNum(hits * 20);
      if (k < 256) t.frame(sweep);
    }
    t.frame(sweep);
    fxqa(".fx-lane-b .fx-log li", r).forEach(function (l, i) { t.after([300, 850, 1400, 2100, 2750, 3350][i], function () { l.classList.add("on"); }); });
    t.after(950, function () { r.dataset.step = "1"; });
    t.after(3450, function () { r.dataset.step = "2"; });
    t.after(4000, function () {
      fxq("#fx-lanes-status").textContent = "The scanner made 5,020 connections to systems that are not yours. Breakwater made none.";
      t.done();
    });
  },
  finish: function (r) { delete r.dataset.step; fxq(".fx-lane-a .fx-lane-n b", r).textContent = "5,020"; }
});

FX.start();
