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

  /* Repository links. On GitHub Pages (<owner>.github.io/<repo>/) they point at the repository. ---- */
  (function repositoryLinks() {
    var meta = $('meta[name="repository"]');
    var repo = meta && meta.content ? meta.content.replace(/\/$/, "") : "";
    var match = /^([a-z0-9-]+)\.github\.io$/i.exec(window.location.hostname);
    if (!repo && match) {
      var first = window.location.pathname.split("/").filter(Boolean)[0];
      repo = "https://github.com/" + match[1] + "/" + (first || match[1] + ".github.io");
    }
    if (!/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+$/.test(repo)) return;
    $$("#github-link, [data-repo-link]").forEach(function (a) { a.href = repo; });
    $$("[data-repo-path]").forEach(function (a) { a.href = repo + "/blob/main/" + a.getAttribute("data-repo-path"); });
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
      el.style.setProperty("--d", Math.min(siblings.indexOf(el), 6) * 80 + "ms");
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

  /* 1 · Hero: the ocean, the breakwater and the attack-surface map ----------------------------- */
  (function hero() {
    var canvas = $("#ocean");
    var surface = $(".surface");
    if (!canvas || !canvas.getContext) return;
    var ctx = canvas.getContext("2d");
    var W = 0;
    var H = 0;
    var ROWS = 38;
    var COLS = 90;
    var HORIZON = 0.17;
    var BOTTOM = 0.94;
    var WALL_FAR = 0.555;
    var WALL_NEAR = 0.6;
    var visible = true;
    var running = false;

    function wallAt(d) { return WALL_FAR + (WALL_NEAR - WALL_FAR) * d; }
    function wave(u, d, t) {
      return Math.sin(u * 17 - t * 1.35 + d * 3.1) * 0.72 + Math.sin(u * 33 - t * 2.05 + d * 7.3) * 0.28;
    }

    function resize() {
      var r = canvas.getBoundingClientRect();
      var dpr = Math.min(window.devicePixelRatio || 1, 2);
      W = r.width;
      H = r.height;
      canvas.width = Math.round(W * dpr);
      canvas.height = Math.round(H * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      COLS = Math.max(44, Math.min(130, Math.round(W / 12)));
      if (!running) draw(reduce ? 3.2 : performance.now() / 1000);
    }

    function draw(t) {
      ctx.clearRect(0, 0, W, H);
      var top = H * HORIZON;
      var span = H * BOTTOM - top;
      for (var j = 0; j < ROWS; j++) {
        var d = j / (ROWS - 1);
        var dd = Math.pow(d, 1.55);
        var yBase = top + dd * span;
        var spread = (0.62 + 0.7 * d) * 1.18;
        var wx = wallAt(d) * W;
        var size = 1 + 1.9 * d;
        var alpha = 0.22 + 0.7 * d;
        var lift = 3 + 17 * dd;
        for (var i = 0; i < COLS; i++) {
          var u = i / (COLS - 1);
          var x = W / 2 + (u - 0.5) * W * spread;
          if (x < -4 || x > W + 4) continue;
          var v = wave(u, d, t);
          var y;
          if (x < wx) {
            var near = (wx - x) / W;
            var amp = 1 + 1.6 * Math.exp(-Math.pow(near / 0.03, 2));
            y = yBase - v * amp * lift;
            if (v > 0.5) {
              ctx.fillStyle = "rgba(255,181,71," + Math.min(1, alpha * (0.55 + (v - 0.5) * 1.6)).toFixed(3) + ")";
            } else {
              ctx.fillStyle = "rgba(150,172,210," + (alpha * (0.42 + 0.25 * (v + 1))).toFixed(3) + ")";
            }
          } else {
            y = yBase - v * 0.12 * lift;
            ctx.fillStyle = "rgba(63,224,197," + (alpha * 0.62).toFixed(3) + ")";
          }
          ctx.fillRect(x - size / 2, y - size / 2, size, size);
        }
      }
      var x0 = wallAt(0) * W;
      var x1 = wallAt(1) * W;
      var gradient = ctx.createLinearGradient(0, top, 0, H * BOTTOM);
      gradient.addColorStop(0, "rgba(63,224,197,0)");
      gradient.addColorStop(0.35, "rgba(63,224,197,0.6)");
      gradient.addColorStop(1, "rgba(63,224,197,1)");
      ctx.beginPath();
      ctx.moveTo(x0, top);
      ctx.lineTo(x1, H * BOTTOM);
      ctx.lineWidth = 14;
      ctx.strokeStyle = "rgba(63,224,197,0.07)";
      ctx.stroke();
      ctx.lineWidth = 2;
      ctx.strokeStyle = gradient;
      ctx.stroke();
    }

    /* Nodes: positions mirror the CSS slots (percentages of the surface). */
    var SLOTS = {
      l1: [14, 31], l2: [31, 48], l3: [17, 64], l4: [40, 27],
      r1: [70, 25], r2: [88, 37], r3: [73, 51], r4: [89, 63]
    };
    var LEFT = ["l1", "l2", "l3", "l4"];
    var RIGHT = ["r1", "r2", "r3", "r4"];
    var POOL = [
      ["rdp", "192.0.2.30", "desktop"], ["shop", "shop.example.com", "globe"], ["elastic", "192.0.2.22", "db"],
      ["files", "files.example.com", "server"], ["docker", "192.0.2.60", "cloud"], ["vpn", "192.0.2.10", "server"],
      ["camera", "192.0.2.41", "camera"], ["redis", "192.0.2.21", "db"]
    ];
    var poolIndex = 0;
    var nodes = $$("#nodes .node").map(function (el, k) {
      var slot = (el.className.match(/slot-(\w\d)/) || [])[1];
      return { el: el, slot: slot, exposed: el.classList.contains("is-exposed"), since: k, lastHit: 0 };
    });
    var clock = nodes.length;

    function place(node, slot) {
      node.el.classList.remove("slot-" + node.slot);
      node.slot = slot;
      node.el.classList.add("slot-" + slot);
    }
    function free(side) {
      return side.filter(function (s) { return !nodes.some(function (n) { return n.slot === s; }); });
    }
    function setState(node, exposed) {
      node.exposed = exposed;
      node.el.classList.toggle("is-exposed", exposed);
      node.el.classList.toggle("is-closed", !exposed);
      $(".node-state", node.el).textContent = exposed ? "exposed" : "closed";
    }
    function label(node) {
      return $(".node-txt b", node.el).textContent + " · " + $(".node-txt small", node.el).textContent;
    }

    var toastBox = $("#toasts");
    function toast(kind, icon, title, sub) {
      if (!toastBox) return;
      var el = doc.createElement("div");
      el.className = "toast " + kind;
      el.innerHTML = '<span class="t-ico"><svg class="i"><use href="#i-' + icon + '"></use></svg></span><span><b></b><span class="t-sub"></span></span>';
      $("b", el).textContent = title;
      $(".t-sub", el).textContent = sub;
      toastBox.appendChild(el);
      var items = $$(".toast:not(.is-out)", toastBox);
      if (items.length > 2) {
        var old = items[0];
        old.classList.add("is-out");
        window.setTimeout(function () { old.remove(); }, 450);
      }
    }

    function fixOne() {
      var exposed = nodes.filter(function (n) { return n.exposed; }).sort(function (a, b) { return a.since - b.since; });
      var target = free(RIGHT)[0];
      if (!exposed.length || !target) return false;
      var node = exposed[0];
      node.el.classList.add("is-fixing");
      window.setTimeout(function () {
        place(node, target);
        window.setTimeout(function () {
          node.el.classList.remove("is-fixing");
          setState(node, false);
          node.since = clock++;
          toast("ok", "check", "Verified fixed", label(node) + " · retest passed");
        }, 900);
      }, 600);
      return true;
    }

    function discoverOne() {
      var closed = nodes.filter(function (n) { return !n.exposed; }).sort(function (a, b) { return a.since - b.since; });
      var target = free(LEFT)[0];
      if (!closed.length || !target) return false;
      var node = closed[0];
      node.el.classList.add("is-gone");
      window.setTimeout(function () {
        var next = POOL[poolIndex++ % POOL.length];
        $(".node-txt b", node.el).textContent = next[0];
        $(".node-txt small", node.el).textContent = next[1];
        $(".node-ico use", node.el).setAttribute("href", "#i-" + next[2]);
        place(node, target);
        setState(node, true);
        node.since = clock++;
        window.setTimeout(function () {
          node.el.classList.remove("is-gone");
          toast("warn", "radar", "New exposure discovered", label(node));
        }, 1700);
      }, 650);
      return true;
    }

    var turn = 0;
    function cycle() {
      if (!visible || doc.hidden) return;
      turn += 1;
      if (turn % 2) { if (!discoverOne()) fixOne(); } else if (!fixOne()) discoverOne();
    }

    function hits(t) {
      var now = performance.now();
      nodes.forEach(function (n) {
        if (!n.exposed || now - n.lastHit < 1300) return;
        var pos = SLOTS[n.slot];
        var x = pos[0] / 100;
        var d = Math.max(0, Math.min(1, Math.pow(Math.max(0, (pos[1] / 100 - HORIZON) / (BOTTOM - HORIZON)), 1 / 1.55)));
        var spread = (0.62 + 0.7 * d) * 1.18;
        var u = (x - 0.5) / spread + 0.5;
        if (wave(u, d, t) > 0.86) {
          n.lastHit = now;
          n.el.classList.add("is-hit");
          window.setTimeout(function () { n.el.classList.remove("is-hit"); }, 900);
        }
      });
    }

    function loop(ts) {
      if (!visible || doc.hidden) { running = false; return; }
      running = true;
      var t = ts / 1000;
      draw(t);
      hits(t);
      window.requestAnimationFrame(loop);
    }
    function start() { if (!running && !reduce) { running = true; window.requestAnimationFrame(loop); } }

    resize();
    var resizeTimer;
    window.addEventListener("resize", function () {
      window.clearTimeout(resizeTimer);
      resizeTimer = window.setTimeout(resize, 120);
    });
    if (reduce) {
      toast("ok", "check", "Verified fixed", "vpn · 192.0.2.10 · retest passed");
      return;
    }
    if (hasIO) {
      new IntersectionObserver(function (entries) {
        visible = entries[0].isIntersecting;
        if (visible) start();
      }).observe(surface);
    }
    doc.addEventListener("visibilitychange", function () { if (!doc.hidden) start(); });
    start();
    window.setTimeout(function () { toast("info", "key", "Scope verified", "example.com · DNS TXT"); }, 900);
    window.setInterval(cycle, 3200);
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
      ["run   ", "#42 · level 2 · retest of finding 17", ""],
      ["egress", "192.0.2.10:443 ", "allowed", "t-ok"],
      ["tcp   ", "192.0.2.10:443 ", "open", ""],
      ["check ", "management page ", "not reachable", "t-ok"],
      ["check ", "CVE-2024-21762 ", "fixed version", "t-ok"],
      ["result", "", "VERIFIED FIXED · evidence stored", "t-ok"]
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
      $("#score-parts").textContent = "exposure 71 · posture 78 · detection 75";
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
      $("#retest-status").textContent = "Verified fixed. The posture score rose from 61 to 74.";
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
        desc: "Public records, imports and posture checks. Nothing a normal visitor would not send.",
        sends: ["Certificate logs, DNS and registry lookups", "Reports you import", "Posture checks of mail, TLS and web headers"],
        needs: ["A verified scope"]
      },
      {
        name: "Level 1 · Safe active",
        desc: "Connects to the service ports listed in the knowledge packs, reads what each service says first, completes an encrypted-connection (TLS) handshake and sends one web (HTTP) request.",
        sends: ["A network connection to known service ports", "Banner read, nothing sent first", "One TLS handshake and one web request per web service"],
        needs: ["A verified scope", "Rules of engagement signed by an administrator"]
      },
      {
        name: "Level 2 · Non-intrusive checks",
        desc: "Read-only requests that confirm a weakness without changing anything on the tested system.",
        sends: ["Everything in level 1", "Checks for open databases, published .git and directory listings", "An optional engine, pinned by version and hash, with intrusive templates excluded"],
        needs: ["A verified scope", "Rules of engagement signed by an administrator"]
      },
      {
        name: "Level 3 · Controlled simulation",
        desc: "One login attempt with a credential you supply for your own system, and a look at the usual administration-panel locations. Nothing is guessed and the credential is never stored, so no account can be locked.",
        sends: ["Everything in level 2", "One login attempt with a credential you supply, never a list", "One request to each usual administration-panel location"],
        needs: ["Rules of engagement signed by an administrator", "Approval by a second administrator"]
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
