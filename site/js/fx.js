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

FX.start();
