/* Pinkward landing page: effects. No dependencies and no network requests.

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
   - FX.replay("name") plays it again from the start, for a button that asks for it (in calm mode
     it only finishes).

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
    replay: function (name) { var e = byName[name]; if (e && e.el && e.play) play(e); },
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

/* The menu marks the section on screen (not an animation: it only answers the scroll). -------- */
(function () {
  var links = fxqa("#nav-links a[href^='#']");
  var targets = links.map(function (a) { return document.getElementById(a.getAttribute("href").slice(1)); });
  var queued = false;
  function update() {
    queued = false;
    var probe = window.innerHeight * 0.35;
    links.forEach(function (a, k) {
      var r = targets[k] && targets[k].getBoundingClientRect();
      if (r && r.top <= probe && r.bottom > probe) a.setAttribute("aria-current", "true");
      else a.removeAttribute("aria-current");
    });
  }
  function onScroll() { if (!queued) { queued = true; window.requestAnimationFrame(update); } }
  window.addEventListener("scroll", onScroll, { passive: true });
  window.addEventListener("resize", onScroll);
  update();
})();

/* 3 · Three counts under the headline climb once ------------------------------------------------
   Each count climbs, then is totalled: its double rule draws and its note comes in. */
FX.register("counts", {
  root: "#fx-stats",
  reset: function (r) {
    fxqa(".fx-stat-n", r).forEach(function (n) { n.textContent = "0"; n.parentNode.classList.remove("is-in"); });
  },
  play: function (r, t) {
    fxqa(".fx-stat-n", r).forEach(function (n, i) {
      t.after(300 + i * 280, function () { fxCount(n, +n.dataset.to, 1000, t); });
      t.after(1300 + i * 280, function () { n.parentNode.classList.add("is-in"); });
    });
    t.after(2500, t.done);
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
      timers.push(window.setTimeout(function () { box.dataset.s = "3"; }, 2000));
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
   Each claim ticks itself in turn, then the seal closes. A click, tap, Enter or Space opens the file
   that backs a claim and a second one closes it; Escape closes it and returns focus to its claim.
   Pointing with a mouse only previews a claim's file: it never opens or closes anything, so it never
   fights the click. The file names become links once the repository address is known (site.js). */
FX.register("claims", {
  root: "#fx-claims",
  init: function (r) {
    var buttons = fxqa(".fx-claim", r);
    var src = fxq(".fx-src", r), slip = fxq(".fx-slip", r);
    var status = fxq("#fx-src-status");
    var hover = window.matchMedia("(hover: hover) and (pointer: fine)");
    var pinned = null, peek = null;
    function place(b) {
      var box = src.getBoundingClientRect(), at = b.getBoundingClientRect();
      var w = slip.offsetWidth, mid = at.left + at.width / 2 - box.left;
      var x = Math.max(0, Math.min(box.width - w, mid - w / 2));
      slip.style.setProperty("--sx", Math.round(x) + "px");
      slip.style.setProperty("--cx", Math.round(Math.max(18, Math.min(w - 18, mid - x))) + "px");
    }
    function show() {
      var b = peek || pinned;
      buttons.forEach(function (x) {
        x.setAttribute("aria-expanded", x === pinned ? "true" : "false");
        x.classList.toggle("is-peek", x === peek && x !== pinned);
        document.getElementById(x.getAttribute("aria-controls")).classList.toggle("is-on", x === b);
      });
      src.classList.toggle("has", !!b);
      if (b) place(b);
    }
    function pin(b) {
      pinned = b;
      peek = null;
      show();
      if (status) {
        status.textContent = b
          ? b.textContent + ": " + fxq(".fx-src-file", document.getElementById(b.getAttribute("aria-controls"))).textContent
          : "File closed.";
      }
    }
    buttons.forEach(function (b) {
      b.addEventListener("click", function () { pin(pinned === b ? null : b); });
      b.addEventListener("mouseenter", function () { if (hover.matches) { peek = b; show(); } });
    });
    r.addEventListener("mouseleave", function () { if (peek) { peek = null; show(); } });
    r.addEventListener("keydown", function (e) {
      if (e.key !== "Escape" || !pinned) return;
      var b = pinned;
      pin(null);
      b.focus();
    });
    window.addEventListener("resize", function () { var b = peek || pinned; if (b) place(b); });
  },
  reset: function (r) {
    r.classList.remove("is-sealed");
    fxqa(".fx-claim", r).forEach(function (b) { b.classList.remove("is-ok"); });
  },
  play: function (r, t) {
    fxqa(".fx-claim", r).forEach(function (b, i) { t.after(300 + i * 420, function () { b.classList.add("is-ok"); }); });
    t.after(2100, function () { r.classList.add("is-sealed"); });
    t.after(3200, t.done);
  },
  finish: function (r) {
    r.classList.add("is-sealed");
    fxqa(".fx-claim", r).forEach(function (b) { b.classList.add("is-ok"); });
  }
});

/* 1 · What the internet sees unfolds from one domain, with the same numbers as the sketch -------
   The map starts pencilled in. The domain is stamped proven, then each system public records name is
   inked in turn: the trunk grows to it, its branch draws, its marker on the drawing lights up and the
   counts move. Last, the addresses that are not proven yours come in, dashed, and stay outside. */
(function () {
  var END = { names: 12, addr: 5, cand: 3 };
  function counts(r, c) { Object.keys(c).forEach(function (k) { fxq('[data-c="' + k + '"]', r).textContent = c[k]; }); }
  function trunk(r, node) {
    var list = fxq(".fx-nodes", r), nodes = fxqa(".fx-node", r), last = nodes[nodes.length - 1];
    var mid = function (n) { return n.offsetTop + n.offsetHeight / 2; };
    list.style.setProperty("--trunk", node ? Math.min(1, mid(node) / mid(last)).toFixed(3) : "0");
  }
  FX.register("map", {
    root: "#fx-map",
    reset: function (r) {
      fxqa(".fx-root, .fx-node, .fx-sk-m, .fx-cands li", r).forEach(function (n) { n.classList.remove("on"); });
      trunk(r, null);
      counts(r, { names: 1, addr: 0, cand: 0 });
    },
    play: function (r, t) {
      var c = { names: 1, addr: 0, cand: 0 };
      var marks = fxqa(".fx-sk-m", r);
      t.after(250, function () { fxq(".fx-root", r).classList.add("on"); });
      fxqa(".fx-node", r).forEach(function (n, i) {
        t.after(800 + i * 430, function () {
          trunk(r, n);
          n.classList.add("on");
          if (marks[i]) marks[i].classList.add("on");
          c.names += +n.dataset.n; c.addr += +n.dataset.a; counts(r, c);
        });
      });
      fxqa(".fx-cands li", r).forEach(function (n, i) {
        t.after(3500 + i * 260, function () { n.classList.add("on"); c.cand += 1; counts(r, c); });
      });
      t.after(4500, function () {
        fxq("#fx-map-status").textContent = "Map complete: 12 names, 5 addresses, 3 to confirm.";
        t.done();
      });
    },
    finish: function (r) {
      fxqa(".fx-root, .fx-node, .fx-sk-m, .fx-cands li", r).forEach(function (n) { n.classList.add("on"); });
      fxq(".fx-nodes", r).style.removeProperty("--trunk");
      counts(r, END);
    }
  });
})();

/* 2 · Reads the record, sends nothing --------------------------------------------------------------
   A scanner sweeps all 256 addresses: each box it knocks on flashes, then stays wine, and its count
   climbs into the thousands. Pinkward reads public records, outlines the 5 addresses proven yours and
   connects once, to one of them. The caption under its block says where it is. */
(function () {
  var CAP = ["Reading public records. Nothing sent.", "5 addresses proven yours. Nothing sent yet.", "1 connection, to 192.0.2.10: proven yours"];
  FX.register("lanes", {
    root: "#fx-lanes",
    reset: function (r) {
      fxqa(".fx-lane-a .fx-grid i", r).forEach(function (c) { c.classList.remove("h"); });
      fxqa(".fx-lane-b .fx-log li", r).forEach(function (l) { l.classList.remove("on"); });
      fxq(".fx-lane-a .fx-lane-n b", r).textContent = "0";
      r.dataset.step = "0";
      fxq("#fx-cap-b").textContent = CAP[0];
    },
    play: function (r, t) {
      var cells = fxqa(".fx-lane-a .fx-grid i", r);
      var count = fxq(".fx-lane-a .fx-lane-n b", r);
      var start = null, k = 0, hits = 0;
      function step(n) { r.dataset.step = String(n); fxq("#fx-cap-b").textContent = CAP[n]; }
      function sweep(now) {
        if (start === null) start = now;
        var to = Math.min(256, Math.floor((now - start) / 2800 * 256));
        for (; k < to; k++) { cells[k].classList.add("h"); if (!cells[k].classList.contains("m")) hits++; }
        count.textContent = fxNum(hits * 20);
        if (k < 256) t.frame(sweep);
      }
      t.after(200, function () { t.frame(sweep); });
      fxqa(".fx-lane-b .fx-log li", r).forEach(function (l, i) { t.after([300, 800, 1300, 2000, 2700, 3300][i], function () { l.classList.add("on"); }); });
      t.after(900, function () { step(1); });
      t.after(3400, function () { step(2); });
      t.after(4300, function () {
        fxq("#fx-lanes-status").textContent = "The scanner made 5,020 connections to systems that are not yours. Pinkward made none.";
        t.done();
      });
    },
    finish: function (r) {
      delete r.dataset.step;
      fxq(".fx-lane-a .fx-lane-n b", r).textContent = "5,020";
      fxq("#fx-cap-b").textContent = CAP[2];
    }
  });
})();

/* How it works shows one picture at a time (site.js sets .is-active as the visitor scrolls the
   steps). fxOnShow(el, fn) runs fn once, the first time el is the active picture and on screen.
   fxRun() gives such a picture its own timers, cancelled by the visitor or by calm mode. */
function fxOnShow(el, fn) {
  var seen = false, ran = false;
  function go() { if (!ran && seen && el.classList.contains("is-active")) { ran = true; io.disconnect(); mo.disconnect(); fn(); } }
  var io = new IntersectionObserver(function (en) { seen = en.some(function (x) { return x.isIntersecting; }); go(); }, { threshold: 0.33 });
  var mo = new MutationObserver(go);
  io.observe(el);
  mo.observe(el, { attributes: true, attributeFilter: ["class"] });
}
function fxRun(end) {
  var ids = [], live = false;
  var run = {
    start: function () { live = true; },
    after: function (ms, fn) { ids.push(window.setTimeout(fn, ms)); },
    stop: function () { ids.forEach(window.clearTimeout); ids = []; if (live) { live = false; end(); } },
    live: function () { return live; }
  };
  FX.onCalm(function (on) { if (on) run.stop(); });
  return run;
}

/* 8 · How it works, step 1: nothing shows until you prove it is yours ---------------------------
   Four stages: the record, the DNS zone, the public lookup, then the data. The visitor can pick
   any stage; the final state (no data-step) shows everything. */
(function () {
  var r = fxq("#fx-own");
  if (!r || !("IntersectionObserver" in window)) return;
  var SAY = ["",
    "Step 1 of 4: Pinkward gives you one text record, made only for you.",
    "Step 2 of 4: you add it to your domain's DNS, where anyone can read it.",
    "Step 3 of 4: Pinkward looks the record up in public DNS. It matches.",
    "Step 4 of 4: only now does anything about example.com appear, or get tested. Pinkward checks every proof again on its own."];
  function go(n) {
    if (n) r.dataset.step = n; else delete r.dataset.step;
    var cur = n || 4;
    fxqa(".fx-own-b", r).forEach(function (b) {
      var k = +b.dataset.go;
      if (k === cur && n) b.setAttribute("aria-current", "step"); else b.removeAttribute("aria-current");
      b.classList.toggle("is-later", k > cur);
    });
    fxq(".fx-own-say", r).textContent = SAY[cur];
  }
  var run = fxRun(function () { go(0); });
  fxqa(".fx-own-b", r).forEach(function (b) {
    b.addEventListener("click", function () { run.stop(); go(+b.dataset.go === 4 ? 0 : +b.dataset.go); });
  });
  fxOnShow(r, function () {
    if (FX.calm()) return;
    run.start();
    go(1);
    run.after(1100, function () { go(2); });
    run.after(2300, function () { go(3); });
    run.after(3500, function () { go(4); });
    run.after(4600, run.stop);
  });
})();

/* 9 · How it works, step 2: what isn't proven waits outside the fence ----------------------------
   The fence draws itself, then proven names glide inside one by one (FLIP) and land with a brief
   mark; the two candidates wait outside until the visitor proves them, and each proof is announced. */
(function () {
  var r = fxq("#fx-fence");
  if (!r) return;
  var fin = fxq(".fx-in", r), fout = fxq(".fx-out", r), outside = fxq(".fx-outside", r), say = fxq(".fx-fence-say", r);
  var IN0 = fin.innerHTML, OUT0 = fout.innerHTML;
  function count() {
    fxq(".fx-nin", r).textContent = fin.children.length;
    fxq(".fx-nout", r).textContent = fout.children.length;
    outside.classList.toggle("is-empty", !fout.children.length);
  }
  function flip(change) {
    var cards = fxqa(".fx-card", r);
    var first = cards.map(function (c) { return c.getBoundingClientRect(); });
    change();
    count();
    if (FX.calm() || !cards[0].animate) return;
    cards.forEach(function (c, i) {
      var b = c.getBoundingClientRect(), dx = first[i].left - b.left, dy = first[i].top - b.top;
      if (Math.abs(dx) + Math.abs(dy) > 1) c.animate([{ transform: "translate(" + dx + "px," + dy + "px)" }, { transform: "none" }], { duration: 420, easing: "cubic-bezier(.2,.7,.2,1)" });
    });
  }
  function land(c) { if (!FX.calm()) { c.classList.remove("is-landed"); void c.offsetWidth; c.classList.add("is-landed"); } }
  var run = fxRun(function () { r.classList.remove("is-drawing"); fin.innerHTML = IN0; fout.innerHTML = OUT0; count(); });
  r.addEventListener("click", function (e) {
    var btn = e.target.closest(".fx-prove");
    if (!btn) return;
    var id = btn.closest(".fx-card").dataset.id;
    run.stop();
    var card = fxq('.fx-card[data-id="' + id + '"]', r);
    var b = fxq(".fx-prove", card);
    var name = fxq(".mono", card).textContent;
    b.disabled = true;
    b.textContent = "Checking the proof…";
    card.classList.add("is-busy");
    fxq(".fx-t-out", card).textContent = "Checking";
    window.setTimeout(function () {
      if (!card.isConnected || !fxq(".fx-prove", card)) return;
      flip(function () { fxq(".fx-prove", card).remove(); card.classList.remove("is-busy"); fin.appendChild(card); });
      land(card);
      say.textContent = name + " is proven yours and moved inside the fence.";
      var next = fxq(".fx-prove", fout);
      if (next) next.focus(); else { card.tabIndex = -1; card.focus({ preventScroll: true }); }
    }, FX.calm() ? 0 : 650);
  });
  if (!("IntersectionObserver" in window)) return;
  fxOnShow(r, function () {
    if (FX.calm()) return;
    run.start();
    fxqa(".fx-card", fin).forEach(function (c) { fout.insertBefore(c, fout.firstChild); });
    count();
    r.classList.add("is-drawing");
    run.after(60, function () { r.classList.remove("is-drawing"); });
    ["vpn", "shop", "mx", "addr"].forEach(function (id, i) {
      run.after(1000 + i * 600, function () {
        var c = fxq('.fx-card[data-id="' + id + '"]', r);
        flip(function () { fin.appendChild(c); });
        land(c);
      });
    });
    run.after(3700, function () {
      say.textContent = "Four proven names are inside the fence. Two candidates wait outside until you prove them.";
      run.stop();
    });
  });
})();

/* 11 · What changed: a divider between last week's look and this week's -------------------------
   Left of the rule is the last look, right of it this look. Drag it (a range input under the whole
   sheet: on touch a vertical swipe still scrolls the page), use the arrow keys, or pick a look. It
   plays once: the rule sweeps last week away, then each change is inked in the list and in its entry
   below, with its first fix. */
(function () {
  var r = fxq("#fx-week");
  if (!r) return;
  var cmp = fxq(".fx-cmp", r), range = fxq(".fx-range", r), btns = fxqa(".fx-wk-btns button", r), marks = fxqa("[data-c]", r);
  function set(v, glide) {
    v = Math.max(0, Math.min(100, Math.round(v)));
    cmp.classList.toggle("is-gliding", !!glide && !FX.calm());
    cmp.style.setProperty("--p", v + "%");
    cmp.classList.toggle("fx-p0", v < 4);
    cmp.classList.toggle("fx-p100", v > 96);
    range.value = v;
    range.setAttribute("aria-valuetext", v === 0 ? "Showing this look" : v === 100 ? "Showing the last look" : v + "% of the last look shown");
    btns.forEach(function (b) { b.setAttribute("aria-pressed", +b.dataset.p === v ? "true" : "false"); });
  }
  function ink(n, on) { marks.forEach(function (m) { if (+m.dataset.c === n) m.classList.toggle("is-inked", on); }); }
  var KEYS = { ArrowLeft: -10, ArrowDown: -10, ArrowRight: 10, ArrowUp: 10, PageDown: -25, PageUp: 25 };
  FX.register("week", {
    root: "#fx-week",
    init: function () {
      range.addEventListener("input", function () { var v = +range.value; FX.finish("week"); set(v, false); });
      range.addEventListener("keydown", function (e) {
        if (e.key !== "Home" && e.key !== "End" && KEYS[e.key] === undefined) return;
        e.preventDefault();
        FX.finish("week");
        set(e.key === "Home" ? 0 : e.key === "End" ? 100 : +range.value + KEYS[e.key], true);
      });
      btns.forEach(function (b) { b.addEventListener("click", function () { FX.finish("week"); set(+b.dataset.p, true); }); });
      set(0, false);
    },
    reset: function () { set(100, false); [1, 2, 3].forEach(function (n) { ink(n, false); }); },
    play: function (root, t) {
      var t0 = null, D = 1700;
      t.after(500, function () {
        t.frame(function tick(now) {
          if (t0 === null) t0 = now;
          var k = Math.min(1, (now - t0) / D);
          set(100 * (1 - (k < 0.5 ? 4 * k * k * k : 1 - Math.pow(-2 * k + 2, 3) / 2)), false);
          if (k < 1) t.frame(tick);
        });
      });
      [1, 2, 3].forEach(function (n, i) { t.after(2450 + i * 480, function () { ink(n, true); }); });
      t.after(4100, t.done);
    },
    finish: function () {
      if (r.getAttribute("data-state") !== "done") set(0, false);
      [1, 2, 3].forEach(function (n) { ink(n, false); });
    }
  });
})();

/* 13 · What is open: pick a door to read what it is and how to close it (no motion). ----------- */
(function () {
  var r = fxq("#fx-doors");
  if (!r) return;
  var doors = fxqa(".fx-door", r);
  function pick(b) {
    doors.forEach(function (d) { d.setAttribute("aria-pressed", d === b ? "true" : "false"); });
    fxqa(".fx-dp", r).forEach(function (p) { p.classList.toggle("on", p.id === b.getAttribute("aria-controls")); });
  }
  doors.forEach(function (b) { b.addEventListener("click", function () { pick(b); }); });
})();

/* 14 · Who else can get in: the key only turns to read. Trying to turn it to write says why not. */
(function () {
  var r = fxq("#fx-key");
  if (!r) return;
  var msg = fxq(".fx-kmsg", r);
  fxq(".fx-try", r).addEventListener("click", function () {
    msg.textContent = "";
    window.setTimeout(function () { msg.textContent = "It will not turn: the role has no write permission. Pinkward can only read settings."; }, 60);
  });
})();

/* The Verified fixed stamp is pressed onto the record: How it works step 6 and the live demo share it.
   The card under it answers the press (class on the card, optional). */
function fxStamp(el, card) {
  el.classList.remove("fx-stamp-drop");
  if (card) card.classList.remove("is-pressed");
  void el.offsetWidth;
  if (FX.calm()) return;
  el.classList.add("fx-stamp-drop");
  if (card) card.classList.add("is-pressed");
}
document.addEventListener("animationend", function (e) {
  if (e.animationName === "fx-stamp") e.target.classList.remove("fx-stamp-drop");
  if (e.animationName === "fx-stamp-press") e.target.classList.remove("is-pressed");
});

/* 24 · How it works, step 6: fixed, then proven in writing ---------------------------------------
   A reported fix is not proof. The retest runs once when the step shows: the slot is pencilled
   ("Not proven yet"), each line of the check is inked, then the stamp is pressed. "Run the retest
   again" replays it. */
(function () {
  var r = fxq("#fx-vf");
  if (!r) return;
  var lines = fxqa(".fx-vf-log li", r), stamp = fxq(".fx-vf-stamp", r), say = fxq(".fx-vf-say", r);
  var DONE = "Verified fixed: retest 42 found the admin page no longer reachable, and kept the proof.";
  var run = fxRun(function () { delete r.dataset.run; lines.forEach(function (l) { l.classList.add("on"); }); });
  function retest() {
    run.stop();
    say.textContent = "";
    if (FX.calm()) { say.textContent = DONE; return; }
    run.start();
    r.dataset.run = "";
    say.textContent = "Retest running.";
    lines.forEach(function (l) { l.classList.remove("on"); });
    lines.forEach(function (l, i) { run.after(300 + i * 480, function () { l.classList.add("on"); }); });
    run.after(2350, function () {
      run.stop();
      fxStamp(stamp, r);
      say.textContent = DONE;
    });
  }
  fxq(".fx-vf-go", r).addEventListener("click", retest);
  if ("IntersectionObserver" in window) fxOnShow(r, function () { if (!FX.calm()) retest(); });
})();

/* 23 · Product tour, What do I fix first: every priority has its deadline -------------------------
   Time runs from the day the problems were found to today (day 11); the visitor can drag it. Each
   track spans one and a half times its deadline (3, 14 or 60 days, the defaults), with the deadline
   ruled at two thirds: the bar fills toward it in the priority's colour, and past it the late days
   are hatched in red. The status follows the app's words: within target, due soon (the last quarter
   of the time, at least a day) or overdue. When it plays, time runs once, smoothly, to today. */
(function () {
  var r = fxq("#fx-due");
  if (!r) return;
  var input = fxq(".fx-due-in", r), rows = fxqa(".fx-due-rows li", r), say = fxq(".fx-due-say", r);
  var T0 = Date.UTC(2026, 11, 6), TODAY = 11;
  function days(n) { return n + (n === 1 ? " day" : " days"); }
  function render(x, announce) {
    var d = Math.round(x), date = new Date(T0 + d * 864e5).toISOString().slice(0, 10), parts = [];
    input.value = d;
    input.setAttribute("aria-valuetext", "Day " + d + ", " + date);
    fxq(".fx-due-d", r).textContent = d;
    fxq(".fx-due-now", r).textContent = date;
    rows.forEach(function (row) {
      var w = +row.dataset.w, left = w - d, f = Math.min(1, x / (1.5 * w)), st, txt;
      if (left < 0) { st = "over"; txt = "Overdue · " + days(-left) + " late"; }
      else if (left <= Math.max(1, Math.round(w * 0.25))) { st = "soon"; txt = left ? "Due soon · " + days(left) + " left" : "Due today"; }
      else { st = "ok"; txt = "Within target · " + days(left) + " left"; }
      if (row.dataset.st !== st && !FX.calm() && r.getAttribute("data-state") !== null) {
        row.classList.remove("is-flip");
        void row.offsetWidth;
        row.classList.add("is-flip");
      }
      row.dataset.st = st;
      row.style.setProperty("--a", Math.min(f, 2 / 3).toFixed(4));
      row.style.setProperty("--o", Math.max(f - 2 / 3, 0).toFixed(4));
      fxq(".fx-due-st", row).textContent = txt;
      parts.push(fxq(".sev", row).textContent + ": " + txt);
    });
    if (announce) say.textContent = "Day " + d + ". " + parts.join(". ") + ".";
  }
  var acc = fxq(".fx-due-accb", r), panel = fxq(".fx-due-panel", r);
  acc.setAttribute("aria-expanded", "false");
  panel.hidden = true;
  acc.addEventListener("click", function () {
    var open = panel.hidden;
    panel.hidden = !open;
    acc.setAttribute("aria-expanded", open ? "true" : "false");
  });
  FX.register("due", {
    root: "#fx-due",
    init: function () {
      input.addEventListener("input", function () { var v = +input.value; FX.finish("due"); render(v, true); });
      render(TODAY);
    },
    reset: function () { r.classList.add("is-running"); render(0); },
    play: function (root, t) {
      var t0 = null, D = 3400;
      t.after(300, function () {
        t.frame(function tick(now) {
          if (t0 === null) t0 = now;
          var k = Math.min(1, (now - t0) / D);
          render(TODAY * (1 - Math.pow(1 - k, 2.2)), k === 1);
          if (k < 1) t.frame(tick); else { r.classList.remove("is-running"); t.after(500, t.done); }
        });
      });
    },
    finish: function () { r.classList.remove("is-running"); if (r.getAttribute("data-state") !== "done") render(TODAY); }
  });
})();

/* 15 · Product tour, look-alike domains: one wrong letter, caught in a sweep ----------------------
   A reading frame compares the look-alike with example.com letter by letter and stops where they
   differ, while the wrong letter is circled in red.
   It sweeps once when the tab is first seen; picking another domain sweeps that one. */
(function () {
  var r = fxq("#fx-lk");
  if (!r) return;
  var btns = fxqa(".fx-lk-btn", r), cases = fxqa(".fx-lk-case", r), say = fxq(".fx-lk-say", r), ex = 0, own = [];
  function stopOwn() { own.forEach(window.clearTimeout); own = []; delete r.dataset.sweep; }
  function show() {
    btns.forEach(function (b) { b.setAttribute("aria-pressed", +b.dataset.ex === ex ? "true" : "false"); });
    cases.forEach(function (c) { c.classList.toggle("on", +c.dataset.ex === ex); });
    return cases[ex];
  }
  function park(g, col) { g.style.setProperty("--bx", col.offsetLeft + "px"); g.style.setProperty("--bw", col.offsetWidth + "px"); }
  function done(c, tell) {
    fxqa(".fx-lk-col, .fx-lk-diffs li", c).forEach(function (e) { e.classList.add("seen"); });
    fxq(".fx-lk-grid", c).classList.remove("is-on", "is-stop");
    if (tell) say.textContent = fxq(".sr-only", c).textContent + " " + fxqa(".fx-lk-diffs li", c).map(function (d) { return d.textContent.slice(1); }).join(". ") + ". Priority: " + fxq(".sev", btns[ex]).textContent + ".";
  }
  function sweep(c, after, end) {
    var cols = fxqa(".fx-lk-col", c), diffs = fxqa(".fx-lk-diffs li", c), g = fxq(".fx-lk-grid", c), hit = fxq(".hit", c), at = 250;
    fxqa(".seen", c).forEach(function (e) { e.classList.remove("seen"); });
    park(g, cols[0]);
    after(60, function () { g.classList.add("is-on"); });
    cols.forEach(function (col, i) {
      after(at, function () { park(g, col); g.classList.toggle("is-stop", col === hit); });
      after(at + 140, function () {
        col.classList.add("seen");
        if (col === hit) diffs[0].classList.add("seen");
        if (i === cols.length - 1) diffs[diffs.length - 1].classList.add("seen");
      });
      at += col === hit ? 1000 : 210;
    });
    after(at + 120, function () { park(g, hit); g.classList.add("is-stop"); });
    after(at + 700, end);
  }
  FX.register("look", {
    root: "#fx-lk",
    init: function () {
      show();
      btns.forEach(function (b) {
        b.addEventListener("click", function () {
          FX.finish("look");
          stopOwn();
          ex = +b.dataset.ex;
          var c = show();
          if (FX.calm()) { done(c, true); return; }
          r.dataset.sweep = "";
          sweep(c, function (ms, fn) { own.push(window.setTimeout(fn, ms)); }, function () { stopOwn(); done(c, true); });
        });
      });
      FX.onCalm(function (on) { if (on && r.dataset.sweep !== undefined) { stopOwn(); done(cases[ex], false); } });
    },
    reset: function () { stopOwn(); show(); },
    play: function (root, t) { sweep(cases[ex], t.after, t.done); },
    finish: function () { cases.forEach(function (c) { done(c, false); }); }
  });
})();

/* 16 · Product tour, mail in your name: from watching mail to refusing forgeries --------------------
   Six steps from p=none to p=reject. At each step three messages run to the mail check: your own
   pass, forged ones are delivered, sent to spam, then refused. Back and Next (or the arrow keys)
   walk the steps. The gate holds at step 3 while one of your own senders fails: pressing Next shows
   what tightening would do to your invoices, and publishing its signing key opens the gate. */
(function () {
  var r = fxq("#fx-dm");
  if (!r) return;
  var NAMES = ["Watch only", "Read the reports", "Fix your own senders", "Send forged mail to spam", "Check the reports again", "Refuse forged mail"];
  var POL = ["none", "none", "none", "quarantine", "quarantine", "reject"];
  var GLOSS = { none: "means watch only: mail is delivered and you get daily reports.", quarantine: "means send to spam: mail that fails the checks goes to the spam folder.", reject: "means refuse: mail that fails the checks is never delivered." };
  var NEXT = ["Next: read the reports", "Next: fix your own senders", "Next: send forged mail to spam", "Next: check the reports again", "Next: refuse forged mail", "All six steps done"];
  var lanes = fxqa(".fx-dm-lanes li", r), next = fxq(".fx-dm-next", r), back = fxq(".fx-dm-back", r), fix = fxq(".fx-dm-fix", r);
  var check = fxq(".fx-dm-check", r), say = fxq(".fx-dm-say", r);
  var step = 3, fixed = false, busy = false, own = [];
  function later(ms, fn) { own.push(window.setTimeout(fn, ms)); }
  function stopOwn() { own.forEach(window.clearTimeout); own = []; busy = false; r.classList.remove("is-moving", "is-held"); }
  function held() { return step === 3 && !fixed; }
  function verdict(s) {
    if (s === 1) return ["ok", "Reports", "Reports are arriving. Nothing is blocked yet."];
    if (!fixed) return ["no", "Gate held", s === 2 ? "The reports show one of your own senders failing: the invoicing service fails DKIM." : "1 of yours failing: the invoicing service fails DKIM. Tightening now would send your own invoices to spam."];
    return [["ok", "Gate open", "All of your own senders pass. Forged mail can go to spam."], ["ok", "Forged mail to spam", "Forged mail now goes to spam. Your own mail still arrives."], ["ok", "Gate open", "The reports show refusing will not block your own mail."], ["ok", "Done", "Forged mail is refused, and your own mail arrives."]][Math.max(0, s - 3)];
  }
  function out(k, s) {
    if (k === "own" || (k === "bill" && fixed)) return ["go", "ok", "sev-ok", "Delivered"];
    if (k === "bill") return ["go", "warn", "sev-urg", "Delivered · fails DKIM"];
    return s < 4 ? ["go", "bad", "sev-imm", "Delivered · forged"] : s < 6 ? ["stop", "warn", "sev-urg", "Sent to spam"] : ["stop", "ok", "sev-ok", "Refused"];
  }
  function lane(l, o) {
    var pill = fxq(".fx-dm-out", l);
    l.dataset.o = o[0];
    l.dataset.tone = o[1];
    pill.className = "sev " + o[2] + " fx-dm-out";
    pill.textContent = o[3];
  }
  function nav() {
    r.dataset.gate = held() ? "held" : "open";
    next.setAttribute("aria-disabled", busy || step >= 6 || held() ? "true" : "false");
    back.setAttribute("aria-disabled", busy || step <= 1 ? "true" : "false");
    fix.hidden = !(step >= 2 && step <= 3 && !fixed);
  }
  function showVerdict(s) {
    var v = verdict(s);
    check.dataset.c = v[0];
    fxq(".fx-dm-ck", r).textContent = v[1];
    fxq(".fx-dm-cm", r).textContent = v[2];
  }
  function run(after, end) {
    busy = true;
    r.classList.add("is-moving");
    lanes.forEach(function (l) { l.classList.add("rst"); l.classList.remove("arr"); });
    void r.offsetWidth;
    lanes.forEach(function (l) { l.classList.remove("rst"); });
    check.dataset.c = "wait";
    fxq(".fx-dm-ck", r).textContent = "Reading";
    fxq(".fx-dm-cm", r).textContent = "this week's reports…";
    nav();
    lanes.forEach(function (l, i) { after(150 + i * 140, function () { l.classList.add("arr"); }); });
    after(150 + lanes.length * 140 + 450, function () {
      busy = false;
      r.classList.remove("is-moving");
      showVerdict(step);
      nav();
      if (end) end();
    });
  }
  function apply(s, after, end) {
    step = s;
    r.dataset.pol = POL[s - 1];
    fxqa(".fx-dm-steps li", r).forEach(function (li, i) {
      li.classList.toggle("done", i + 1 < s);
      if (i + 1 === s) li.setAttribute("aria-current", "step"); else li.removeAttribute("aria-current");
    });
    fxq(".fx-dm-n", r).textContent = s;
    fxq(".fx-dm-cur", r).textContent = NAMES[s - 1];
    fxq(".fx-dm-p", r).textContent = "p=" + POL[s - 1];
    fxq(".fx-dm-gloss", r).innerHTML = "<b>p=" + POL[s - 1] + "</b> " + GLOSS[POL[s - 1]];
    fxq(".fx-dm-nt", r).textContent = NEXT[s - 1];
    lanes.forEach(function (l) { lane(l, out(l.dataset.k, s)); });
    if (after) run(after, end); else { showVerdict(s); nav(); }
  }
  function tell(text) { say.textContent = ""; window.setTimeout(function () { say.textContent = text; }, 60); }
  /* Next while the gate is held: the invoices run to the gate as they would at p=quarantine, and stop. */
  function hold() {
    var bill = lanes[1];
    tell("Not yet. " + verdict(3)[2] + " Publish its signing key first.");
    if (FX.calm()) return;
    stopOwn();
    busy = true;
    r.classList.add("is-held");
    bill.classList.add("rst");
    bill.classList.remove("arr");
    lane(bill, ["stop", "warn", "sev-urg", "Would go to spam"]);
    void r.offsetWidth;
    bill.classList.remove("rst");
    later(120, function () { bill.classList.add("arr"); });
    later(1900, function () { stopOwn(); apply(3); });
  }
  function go(d) {
    if (r.getAttribute("data-state") === "playing") FX.finish("dmarc");
    else if (busy && !r.classList.contains("is-held")) return;
    if (d > 0 && held()) { hold(); return; }
    var s = step + d;
    if (s < 1 || s > 6) return;
    stopOwn();
    apply(s, FX.calm() ? null : later);
    tell("Step " + s + " of 6: " + NAMES[s - 1] + ". " + verdict(s)[2]);
  }
  FX.register("dmarc", {
    root: "#fx-dm",
    init: function () {
      next.addEventListener("click", function () { go(1); });
      back.addEventListener("click", function () { go(-1); });
      fix.addEventListener("click", function () {
        if (r.getAttribute("data-state") === "playing") FX.finish("dmarc");
        stopOwn();
        fixed = true;
        apply(step, FX.calm() ? null : later, function () { next.focus(); });
        if (FX.calm()) next.focus();
        tell("Signing key published. The invoicing service passes DKIM, so the gate is open: " + NEXT[step - 1] + ".");
      });
      r.addEventListener("keydown", function (e) {
        if (e.target.closest && e.target.closest(".fx-dm-nav") && (e.key === "ArrowRight" || e.key === "ArrowLeft")) {
          e.preventDefault();
          go(e.key === "ArrowRight" ? 1 : -1);
        }
      });
      FX.onCalm(function (on) { if (on && busy) { stopOwn(); apply(step); } });
      nav();
    },
    reset: function () { stopOwn(); fixed = false; apply(1); },
    play: function (root, t) {
      apply(1, t.after);
      t.after(1700, function () { apply(2, t.after); });
      t.after(3300, function () { apply(3, t.after, t.done); });
    },
    finish: function () { if (r.getAttribute("data-state") !== "done") { stopOwn(); fixed = false; apply(3); } }
  });
})();

/* 21 · Product tour, attack paths: close one door and the chain comes apart -----------------------
   Lines are drawn between the real positions of the boxes (left to right, or top to bottom when
   the columns stack). It plays once: each column is inked in turn, with the lines that reach it.
   Taking the admin page off the internet runs as in the app: the problem stays open until a retest
   confirms it is gone, then the chain rule is applied again from each problem's own priority. A
   chain only raises, so once it is broken it raises nothing, and the flaw keeps its own Immediate.
   Pressing again puts the admin page back. */
(function () {
  var r = fxq("#fx-ap");
  if (!r) return;
  var NS = "http://www.w3.org/2000/svg";
  var map = fxq(".fx-ap-map", r), svg = fxq(".fx-ap-edges", r), btn = fxq(".fx-ap-act", r), cols = fxqa(".fx-ap-col", r), live = fxq(".fx-ap-live", r);
  /* from, to, column it reaches, kind: "" plain, "door" the line that is cut, "chain" a line the chain draws */
  var EDGES = [["h", "s", 1, ""], ["s", "p1", 2, ""], ["s", "p2", 2, "door"], ["p1", "c", 3, "chain"], ["p2", "c", 3, "chain"]];
  var run = fxRun(function () { r.classList.remove("is-pending"); setCut(true); });
  function draw() {
    var m = map.getBoundingClientRect();
    if (!m.width) return;
    svg.setAttribute("viewBox", "0 0 " + m.width.toFixed(1) + " " + m.height.toFixed(1));
    svg.textContent = "";
    EDGES.forEach(function (e) {
      var a = fxq('[data-id="' + e[0] + '"]', map).getBoundingClientRect(), b = fxq('[data-id="' + e[1] + '"]', map).getBoundingClientRect(), d, k;
      if (b.left >= a.right - 1) {
        var x1 = a.right - m.left, y1 = a.top + a.height / 2 - m.top, x2 = b.left - m.left, y2 = b.top + b.height / 2 - m.top;
        k = (x1 + x2) / 2;
        d = "M" + x1 + " " + y1 + "C" + k + " " + y1 + " " + k + " " + y2 + " " + x2 + " " + y2;
      } else {
        var u1 = a.left + a.width / 2 - m.left, v1 = a.bottom - m.top, u2 = b.left + b.width / 2 - m.left, v2 = b.top - m.top;
        k = (v1 + v2) / 2;
        d = "M" + u1 + " " + v1 + "C" + u1 + " " + k + " " + u2 + " " + k + " " + u2 + " " + v2;
      }
      var p = document.createElementNS(NS, "path");
      p.setAttribute("d", d);
      p.setAttribute("pathLength", "1");
      p.setAttribute("class", "fx-ap-e" + (e[3] ? " is-" + e[3] : "") + (cols[e[2]].classList.contains("on") ? " on" : ""));
      p.dataset.col = e[2];
      svg.appendChild(p);
      if (e[3] === "door") {
        var pt = p.getPointAtLength(p.getTotalLength() / 2), g = document.createElementNS(NS, "g");
        g.setAttribute("class", "fx-ap-x");
        g.setAttribute("transform", "translate(" + pt.x.toFixed(1) + " " + pt.y.toFixed(1) + ")");
        g.innerHTML = '<circle r="9" pathLength="1"></circle><path d="M-3.5 -3.5L3.5 3.5M3.5 -3.5L-3.5 3.5"></path>';
        svg.appendChild(g);
      }
    });
  }
  function light(i) {
    cols[i].classList.add("on");
    fxqa('.fx-ap-e[data-col="' + i + '"]', svg).forEach(function (p) { p.classList.add("on"); });
  }
  function say(k) { live.textContent = ""; window.setTimeout(function () { live.textContent = fxq(".fx-ap-say " + k, r).textContent; }, 60); }
  function setCut(cut) {
    r.classList.toggle("is-cut", cut);
    btn.setAttribute("aria-pressed", cut ? "true" : "false");
  }
  btn.addEventListener("click", function () {
    FX.finish("paths");
    run.stop();
    if (r.classList.contains("is-cut") || FX.calm()) {
      var cut = !r.classList.contains("is-cut");
      setCut(cut);
      say(cut ? ".v1" : ".v0");
      return;
    }
    /* the door closes first; the problem stays open until the retest, then the chain comes apart */
    run.start();
    r.classList.add("is-pending");
    btn.setAttribute("aria-pressed", "true");
    live.textContent = "Admin page taken off the internet. Retest running.";
    run.after(1300, function () { run.stop(); say(".v1"); });
  });
  if ("ResizeObserver" in window) new ResizeObserver(draw).observe(map); else window.addEventListener("resize", draw);
  FX.register("paths", {
    root: "#fx-ap",
    init: draw,
    reset: function () { cols.forEach(function (c) { c.classList.remove("on"); }); draw(); },
    play: function (root, t) {
      [0, 1, 2, 3].forEach(function (i) { t.after(200 + i * 650, function () { light(i); }); });
      t.after(2900, t.done);
    },
    finish: function () { cols.forEach(function (c, i) { light(i); }); }
  });
})();

/* 19 · Product tour, Who else can get in: vendor access that runs out on time ----------------------
   The date line runs from mid-November to today. When it passes a vendor's end date the access turns
   past due and a problem opens by itself. The visitor can move the date (no motion of its own). */
(function () {
  var r = fxq("#fx-vend");
  if (!r) return;
  var T0 = Date.UTC(2026, 8, 1), SPAN = 153, TODAY = 107;
  var input = fxq(".fx-vend-in", r), rows = fxqa(".fx-vend-row", r), say = fxq(".fx-vend-say", r);
  function at(d, announce) {
    var date = new Date(T0 + d * 864e5).toISOString().slice(0, 10), past = false;
    r.style.setProperty("--x", (d / SPAN * 100).toFixed(2) + "%");
    fxq(".fx-vend-d", r).textContent = date;
    input.value = d;
    input.setAttribute("aria-valuetext", date);
    rows.forEach(function (row) {
      var over = d > +row.dataset.end, st = fxq(".fx-vend-st", row);
      st.className = (over ? "sev sev-imm" : "tag tag-ok") + " fx-vend-st";
      st.textContent = over ? "Past its end date" : "Active";
      if (over) past = true;
    });
    r.classList.toggle("is-early", !past);
    if (announce) say.textContent = date + ": " + (past ? "Harborlight IT Services is past its end date, so a problem opened." : "every vendor access is still within its end date.");
  }
  input.addEventListener("input", function () { at(+input.value, true); });
  at(TODAY);
})();

/* 26 · Safety band: the guard asks three questions before every connection ------------------------
   Three test connections arrive one after another. For each one the line is drawn up to the guard,
   the guard answers its questions in order (I, II, III) and stops at the first "no": two are sent
   along a brass line, the third is not yours and is denied with a coral cross. Each lands in the
   activity record and the totals under its double rule count up. About 4.6 s, once.
   Emergency stop is a real toggle: while pressed, the guard refuses everything. */
(function () {
  var r = fxq("#fx-eg");
  if (!r) return;
  var OK = ["No", "Yes · yours, level 2", "Yes"];
  var C = [
    { dst: "192.0.2.10:443", a: OK, s: ["ok", "ok", "ok"], res: "Three answers allow it. Sent.", rc: "ok" },
    { dst: "192.0.2.21:6379", a: OK, s: ["ok", "ok", "ok"], res: "Three answers allow it. Sent.", rc: "ok" },
    { dst: "203.0.113.9:443", a: ["No", "No · not yours", "Not asked"], s: ["ok", "bad", "na"], res: "One \"no\" and nothing is sent. Denied, and logged.", rc: "bad" }];
  var STOP = { dst: "every address", a: ["Yes · emergency stop", "Not asked", "Not asked"], s: ["bad", "na", "na"], res: "Testing is paused. Nothing is sent until an administrator resumes it.", rc: "bad" };
  var qs = fxqa(".fx-eg-qs li", r), lin = fxq(".fx-eg-in", r), outs = fxqa(".fx-eg-o", r), tg = fxqa(".fx-eg-t", r), logs = fxqa(".fx-eg-log li", r);
  var tot = fxqa(".fx-eg-c", r), btn = fxq(".fx-eg-stop", r), say = fxq(".fx-eg-say", r), lab = fxq(".fx-eg-ch .fx-eg-lab", r), x = fxq(".fx-eg-x", r), bl = fxq(".fx-eg-bl", r);
  var stopRow = null;
  function on(list, v) { (list.forEach ? list : [list]).forEach(function (e) { e.classList.toggle("on", v !== false); }); }
  function count(n) { var c = [n, Math.min(n, 2), Math.max(0, n - 2)]; tot.forEach(function (b, i) { b.textContent = c[i]; }); }
  function panel(c, i, shown) {
    lab.textContent = i < 0 ? "Emergency stop" : "Connection " + (i + 1) + " of 3";
    fxq(".fx-eg-dst", r).textContent = c.dst;
    qs.forEach(function (li, k) { li.className = k < shown ? c.s[k] : "pend"; fxq("b span", li).textContent = k < shown ? c.a[k] : "asking"; });
    var res = fxq(".fx-eg-res", r);
    res.dataset.rc = shown >= 3 ? c.rc : "";
    res.textContent = shown >= 3 ? c.res : "Checking, one question at a time.";
  }
  function draw(tone) {
    lin.classList.remove("go");
    lin.dataset.tone = tone;
    void lin.getBoundingClientRect();
    lin.classList.add("go");
  }
  function stopped() { return r.classList.contains("is-stopped"); }
  function final() { panel(C[2], 2, 3); lin.dataset.tone = "bad"; on(outs); on(tg); on(logs); on(x); on(bl); count(3); r.classList.remove("is-asking"); }
  btn.addEventListener("click", function () {
    FX.finish("guard");
    var s = !stopped();
    r.classList.toggle("is-stopped", s);
    btn.setAttribute("aria-pressed", s ? "true" : "false");
    if (s) {
      panel(STOP, -1, 3);
      stopRow = document.createElement("li");
      stopRow.className = "is-stop on";
      stopRow.innerHTML = "<span>14:02:04</span><span>emergency stop</span><b>pressed</b><span>every test ended</span>";
      fxq(".fx-eg-log ol", r).appendChild(stopRow);
      say.textContent = "Emergency stop pressed. Every test ended at once, and the guard refuses every connection. The stop is in the activity record.";
    } else {
      if (stopRow) { stopRow.remove(); stopRow = null; }
      final();
      say.textContent = "Testing resumed, inside the same signed rules.";
    }
  });
  FX.register("guard", {
    root: "#fx-eg",
    reset: function () { lin.classList.remove("go"); on(outs, false); on(tg, false); on(logs, false); on(x, false); on(bl, false); count(0); panel(C[0], 0, 0); },
    play: function (root, t) {
      C.forEach(function (c, i) {
        var b = 200 + i * 1450;
        function step(ms, fn) { t.after(b + ms, function () { if (!stopped()) fn(); }); }
        step(0, function () { panel(c, i, 0); draw(c.rc); });
        step(380, function () { r.classList.add("is-asking"); panel(c, i, 1); });
        step(600, function () { panel(c, i, 2); });
        step(820, function () { panel(c, i, 3); r.classList.remove("is-asking"); });
        step(960, function () { if (i < 2) on(outs[i]); else { on(x); on(bl); } on(tg[i]); on(logs[i]); count(i + 1); });
      });
      t.after(4300, function () { if (!stopped()) say.textContent = "203.0.113.9 is not yours, so the guard denied it and logged it. Three connections asked, two sent, one denied."; });
      t.after(4700, t.done);
    },
    finish: function () { lin.classList.add("go"); if (!stopped()) final(); }
  });
})();

/* 27 · Safety band: the level staircase ------------------------------------------------------------
   The four levels are a radio group drawn as stairs: any step can be chosen by tap, click or arrow
   keys. It opens on level 3, where every sign-off is visible (no motion). */
(function () {
  var r = fxq("#fx-lvl");
  if (!r) return;
  var steps = fxqa(".fx-lvl-st", r), panels = fxqa(".fx-lvl-p", r), lvl = 3;
  function set(l, focus) {
    lvl = Math.max(0, Math.min(3, l));
    steps.forEach(function (s, i) {
      s.setAttribute("aria-checked", i === lvl ? "true" : "false");
      s.tabIndex = i === lvl ? 0 : -1;
      s.classList.toggle("is-climbed", i <= lvl);
    });
    panels.forEach(function (p, i) { p.classList.toggle("on", i === lvl); });
    if (focus) steps[lvl].focus();
  }
  function user(l, focus) {
    set(l, focus);
    var p = panels[lvl];
    fxq(".fx-lvl-say", r).textContent = fxq("h4", p).textContent + ". " + fxq("p", p).textContent + " Needs: " + fxqa(".fx-lvl-needs li", p).map(function (li) { return li.textContent; }).join(", ") + ".";
  }
  steps.forEach(function (s, i) {
    s.addEventListener("click", function () { user(i); });
    s.addEventListener("keydown", function (e) {
      var m = { ArrowRight: 1, ArrowUp: 1, ArrowLeft: -1, ArrowDown: -1 }[e.key];
      if (m) { e.preventDefault(); user(lvl + m, true); }
      else if (e.key === "Home") { e.preventDefault(); user(0, true); }
      else if (e.key === "End") { e.preventDefault(); user(3, true); }
    });
  });
  set(3);
})();

/* 28 · Detection drills: a drill you can time ----------------------------------------------------
   Run a drill sends one harmless connection through the guard to 192.0.2.21:6379 (the rule is the
   one the app generates for that service, suricata:1018003). The route is inked as it travels, the
   clock runs until the visitor's own alarm rings at 00:38, the Public web apps cell changes from
   pencil to Caught and the totals move from 11 to 12; at 00:39 the alert is back and the result is
   pressed like a seal. About 4 s. It plays once on entry, and again on every press of the button. */
(function () {
  var r = fxq("#fx-al");
  if (!r) return;
  var time = fxq(".fx-al-time", r), steps = fxqa(".fx-al-steps li", r), cell = fxq("[data-drill]", r), res = fxq(".fx-al-res", r);
  var say = fxq(".fx-al-say", r), asked = false;
  function clock(s) { time.textContent = "00:" + (s < 10 ? "0" : "") + s; }
  function at(step, hit) {
    steps.forEach(function (li, i) { li.classList.toggle("on", i <= step); });
    r.dataset.step = step;
    cell.classList.toggle("is-ok", hit);
    cell.classList.toggle("is-none", !hit);
    fxq("em", cell).textContent = hit ? "Caught" : "Not tested";
    fxq(".fx-al-n-ok", r).textContent = hit ? "12" : "11";
    fxq(".fx-al-n-none", r).textContent = hit ? "2" : "3";
  }
  fxq(".fx-al-run", r).addEventListener("click", function () { asked = true; FX.replay("drill"); });
  FX.register("drill", {
    root: "#fx-al-d",
    reset: function () { clock(0); at(-1, false); cell.classList.remove("is-new"); res.classList.remove("fx-stamp-drop"); },
    play: function (root, t) {
      t.after(120, function () { at(0, false); });
      t.after(520, function () { clock(1); at(1, false); });
      t.after(820, function () {
        var start = null;
        t.frame(function tick(now) {
          if (start === null) start = now;
          var p = Math.min(1, (now - start) / 2400);
          clock(1 + Math.round(37 * (1 - Math.pow(1 - p, 1.6))));
          if (p < 1) { t.frame(tick); return; }
          at(2, true);
          cell.classList.add("is-new");
          t.after(420, function () { clock(39); at(3, true); res.classList.add("fx-stamp-drop"); });
          t.after(1150, t.done);
        });
      });
    },
    finish: function () {
      delete r.dataset.step;
      clock(39);
      at(3, true);
      if (asked) { asked = false; say.textContent = "Drill finished: your alarm rang after 38 seconds. Public web apps (T1190) now counts as caught: 12 caught, 2 missed, 2 not tested."; }
    }
  });
})();

/* 29 · How it's built: a record nobody can quietly rewrite -----------------------------------------
   Five activity-record events, each with the real SHA-256 of (previous hash | time|who|what).
   "Change event 3" moves one date by a year: its hash changes, so event 4's "previous" no longer
   matches and the chain shows broken from there. "Restore" puts it back (no motion). */
(function () {
  var r = fxq("#fx-hc");
  if (!r) return;
  var OLD = "2bc18fa0…ab6b", NEW = "5a1bfeb0…f641";
  var change = fxq(".fx-hc-change", r), restore = fxq(".fx-hc-restore", r), flags = fxqa(".fx-hc-flag", r);
  function set(broken) {
    r.classList.toggle("is-broken", broken);
    fxq(".fx-hc-t", r).textContent = broken ? "Five events, one broken chain" : "Five events, one unbroken chain";
    fxq(".fx-hc-date", r).textContent = broken ? "2028-01-15" : "2027-01-15";
    fxq('[data-i="2"] .fx-hc-self', r).textContent = broken ? NEW : OLD;
    var say = ["", "", "Changed later: 2027 became 2028", "Broken here: \"previous\" no longer matches event 3", "Cannot be trusted either"];
    flags.forEach(function (f, i) { f.textContent = broken ? say[i] : ""; });
    fxq("use", fxq(".fx-hc-status", r)).setAttribute("href", broken ? "#i-x" : "#i-check");
    fxq(".fx-hc-msg", r).textContent = broken ? "Chain broken after event 3 · events 4 and 5 can no longer be trusted" : "Chain verified · 5 of 5 events match";
    change.disabled = broken;
    restore.disabled = !broken;
  }
  change.addEventListener("click", function () { set(true); restore.focus(); });
  restore.addEventListener("click", function () { set(false); change.focus(); });
})();

/* 30 · Who it is for, advisers: every client on one chart ------------------------------------------
   Each organization the consultant advises is one row: its problems by priority, how many are late
   and its score. Pressing a row shows how far that organization lets the consultant in. On entry
   the bars are drawn row by row and the late counts and scores count up; then Saltmarsh Logistics
   is chosen, its row takes the burgundy rule and its access sheet is inked in (about 2 s). */
(function () {
  var r = fxq("#fx-pf");
  if (!r) return;
  var orgs = fxqa(".fx-pf-org", r), cards = fxqa(".fx-pf-card", r), nums = fxqa(".fx-pf-num b", r);
  fxqa(".fx-pf-fill i", r).forEach(function (i) { i.style.setProperty("flex-grow", i.getAttribute("data-w")); });
  function pick(k) {
    r.classList.toggle("is-unpicked", !k);
    orgs.forEach(function (b) { b.setAttribute("aria-pressed", b.getAttribute("data-org") === k ? "true" : "false"); });
    cards.forEach(function (c) { c.hidden = c.getAttribute("data-for") !== (k || "salt"); });
  }
  orgs.forEach(function (b) { b.addEventListener("click", function () { FX.finish("portfolio"); pick(b.getAttribute("data-org")); }); });
  pick("salt");
  FX.register("portfolio", {
    root: "#fx-pf",
    reset: function () { nums.forEach(function (b) { b.textContent = "0"; }); pick(""); },
    play: function (root, t) {
      fxqa(".fx-pf-list li", r).forEach(function (li, i) {
        fxqa(".fx-pf-num b", li).forEach(function (b) { t.after(i * 220, function () { fxCount(b, +b.getAttribute("data-to"), 900, t); }); });
      });
      t.after(1650, function () { pick("salt"); });
      t.after(2100, t.done);
    },
    finish: function () {
      nums.forEach(function (b) { b.textContent = b.getAttribute("data-to"); });
      if (r.classList.contains("is-unpicked")) pick("salt");
    }
  });
})();

/* 20 · Glossary notes on acronyms -----------------------------------------------------------------
   Each marked acronym is a button. Tap or click pins its note open; keyboard focus and a mouse
   hover open it too; Escape, a tap elsewhere or leaving closes it. The note is kept on screen.
   Without scripts the note reads inline, in brackets. */
(function () {
  var all = fxqa(".fx-gl");
  if (!all.length) return;
  var cur = null, pinned = false, at = 0;
  function place(g) {
    var n = fxq(".fx-gl-n", g);
    n.style.setProperty("--dx", "0px");
    var b = n.getBoundingClientRect(), pad = 12, dx = 0, lo = 0, hi = document.documentElement.clientWidth;
    var box = g.closest(".vig, figure");
    if (box) { var c = box.getBoundingClientRect(); lo = Math.max(lo, c.left); hi = Math.min(hi, c.right); }
    if (b.right > hi - pad) dx = hi - pad - b.right;
    if (b.left + dx < lo + pad) dx = lo + pad - b.left;
    n.style.setProperty("--dx", Math.round(dx) + "px");
  }
  function open(g) {
    if (cur === g) return;
    close();
    cur = g;
    at = Date.now();
    g.classList.add("is-open");
    fxq(".fx-gl-b", g).setAttribute("aria-expanded", "true");
    place(g);
  }
  function close() {
    if (!cur) return;
    cur.classList.remove("is-open");
    fxq(".fx-gl-b", cur).setAttribute("aria-expanded", "false");
    cur = null;
    pinned = false;
  }
  all.forEach(function (g) {
    var b = fxq(".fx-gl-b", g);
    b.addEventListener("click", function (e) {
      e.stopPropagation();
      if (cur === g && pinned) { close(); return; }
      if (cur === g && Date.now() - at > 400) { close(); return; }
      open(g);
      pinned = true;
    });
    b.addEventListener("focus", function () { open(g); });
    b.addEventListener("blur", function () { if (cur === g) close(); });
    g.addEventListener("pointerenter", function (e) { if (e.pointerType === "mouse") open(g); });
    g.addEventListener("pointerleave", function (e) { if (e.pointerType === "mouse" && cur === g && !pinned && document.activeElement !== b) close(); });
  });
  document.addEventListener("keydown", function (e) { if (e.key === "Escape" && cur) close(); });
  document.addEventListener("click", function (e) { if (cur && !cur.contains(e.target)) close(); });
  window.addEventListener("resize", function () { if (cur) place(cur); });
})();

FX.start();
