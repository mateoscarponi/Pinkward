/* Breakwater landing page behaviour. No dependencies, no network requests. */
(function () {
  "use strict";

  var reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  /* Repository link: on GitHub Pages (<owner>.github.io/<repo>/) point at the repository. */
  function repositoryUrl() {
    var host = window.location.hostname;
    var match = /^([a-z0-9-]+)\.github\.io$/i.exec(host);
    if (!match) return null;
    var repo = window.location.pathname.split("/").filter(Boolean)[0] || match[1] + ".github.io";
    return "https://github.com/" + match[1] + "/" + repo;
  }
  var repo = repositoryUrl();
  if (repo) {
    var gh = document.getElementById("github-link");
    var docs = document.getElementById("docs-link");
    if (gh) gh.href = repo;
    if (docs) docs.href = repo + "#documentation";
  }

  /* 1. Attack-surface map: waves hit nodes (amber), then the nodes are closed (green). */
  var nodes = Array.prototype.slice.call(document.querySelectorAll(".node[data-node]"));
  if (reduceMotion) {
    nodes.forEach(function (node, index) {
      node.classList.add(index % 3 === 0 ? "hit" : "safe");
    });
  } else if (nodes.length) {
    var order = 0;
    window.setInterval(function () {
      var node = nodes[order % nodes.length];
      order += 1;
      node.classList.remove("safe");
      node.classList.add("hit");
      window.setTimeout(function () {
        node.classList.remove("hit");
        node.classList.add("safe");
      }, 1400);
      if (order % (nodes.length * 2) === 0) {
        nodes.forEach(function (n) { n.classList.remove("safe"); });
      }
    }, 1100);
  }

  /* 3. Pipeline: one asset, the company VPN, through six steps. */
  var STAGES = [
    {
      title: "Verify ownership",
      text: "Before anything is shown or tested, Saltmarsh proves it controls example.com by publishing one DNS TXT record, and its address block through reverse DNS.",
      output: "_exposure-ownership.example.com  TXT  \"exposure-ownership=8Jf…Q2\"\nScope example.com ........ verified until 2027-02-26\nScope 192.0.2.0/24 ...... verified until 2027-02-26"
    },
    {
      title: "Discover",
      text: "Certificate logs, DNS and registry records turn the verified domain into host names, mail servers and addresses. Anything outside the verified scopes waits as a candidate.",
      output: "ct     vpn.example.com       → 192.0.2.10   confirmed\nct     shop.example.com      → 198.51.100.7 candidate (hosting provider)\ndns_mx mx1.mail.example.net                candidate\n12 host names · 5 addresses · 9 confirmed · 3 to verify"
    },
    {
      title: "Test safely",
      text: "At level 2, every connection passes the egress guard. The VPN answers on 443 and identifies itself; a read-only check confirms the firmware family.",
      output: "egress  192.0.2.10:443  allowed (192.0.2.0/24, level 2, window open)\ntcp     192.0.2.10:443  open   \"FortiGate SSL VPN\"\negress  203.0.113.9:443 refused (outside the verified scopes)"
    },
    {
      title: "Prioritise",
      text: "The service matches the remote-access pack. Its vendor has a flaw in CISA's Known Exploited Vulnerabilities catalog, so the transparent model puts it first.",
      output: "fingerprint   ssl-vpn-gateway (identified)\nexploitation  active (KEV: CVE-2024-21762, possible: confirm firmware)\nexposure      open · automatable · impact high\npriority      IMMEDIATE · fix within 3 days"
    },
    {
      title: "Fix",
      text: "A plain-language plan, removing exposure first. The team patches the firmware and moves the admin page off the internet.",
      output: "1. Stop exposing the management interface   ✓\n2. Patch to a fixed release now               ✓\n3. Look for signs of compromise               ✓\n4. Require phishing-resistant MFA             in progress"
    },
    {
      title: "Prove & detect",
      text: "A retest of this one finding confirms the fix with evidence, and a detection drill checks that the rule for this service raises an alert.",
      output: "retest  192.0.2.10:443  check passed → VERIFIED FIXED 2026-11-28 14:02 UTC\ndrill   a41c…  alert received after 38 s · T1133 covered"
    }
  ];
  var tabs = Array.prototype.slice.call(document.querySelectorAll(".stages [role=tab]"));
  var panel = document.getElementById("stage-panel");
  var token = document.getElementById("token");

  function select(index, focus) {
    var stage = STAGES[index];
    tabs.forEach(function (tab, i) {
      var on = i === index;
      tab.setAttribute("aria-selected", on ? "true" : "false");
      tab.tabIndex = on ? 0 : -1;
      if (on && focus) tab.focus();
    });
    panel.setAttribute("aria-labelledby", tabs[index].id);
    document.getElementById("stage-title").textContent = stage.title;
    document.getElementById("stage-text").textContent = stage.text;
    document.getElementById("stage-output").firstChild.textContent = stage.output;
    if (token) {
      token.setAttribute("transform", "translate(" + Math.round((index / (STAGES.length - 1)) * 580) + " 0)");
      token.classList.toggle("done", index === STAGES.length - 1);
    }
  }
  tabs.forEach(function (tab, i) {
    tab.addEventListener("click", function () { select(i, false); });
    tab.addEventListener("keydown", function (event) {
      var next = null;
      if (event.key === "ArrowRight") next = (i + 1) % tabs.length;
      if (event.key === "ArrowLeft") next = (i - 1 + tabs.length) % tabs.length;
      if (event.key === "Home") next = 0;
      if (event.key === "End") next = tabs.length - 1;
      if (next !== null) {
        event.preventDefault();
        select(next, true);
      }
    });
  });

  /* 4. Demo: retest the VPN finding. */
  var retest = document.getElementById("retest");
  var log = document.getElementById("probe-log");
  var LINES = [
    "run #42 · level 2 · retest of finding 17",
    "egress   192.0.2.10:443 allowed (verified scope, window open)",
    "tcp      192.0.2.10:443 open",
    "check    firmware no longer matches CVE-2024-21762",
    "result   VERIFIED FIXED · evidence stored"
  ];

  function animateScore(from, to) {
    var el = document.getElementById("score-value");
    if (reduceMotion) { el.textContent = to; return; }
    var start = null;
    var done = false;
    function frame(ts) {
      if (done) return;
      if (start === null) start = ts;
      var t = Math.min(1, (ts - start) / 900);
      el.textContent = Math.round(from + (to - from) * t);
      if (t < 1) window.requestAnimationFrame(frame);
    }
    window.requestAnimationFrame(frame);
    /* Animation frames pause in background tabs; make sure the final value is shown. */
    window.setTimeout(function () {
      done = true;
      el.textContent = to;
    }, 1000);
  }

  if (retest && log) {
    retest.addEventListener("click", function () {
      retest.disabled = true;
      retest.textContent = "Retesting…";
      log.textContent = "";
      LINES.forEach(function (line, i) {
        window.setTimeout(function () {
          var li = document.createElement("li");
          li.textContent = line;
          log.appendChild(li);
          window.setTimeout(function () { li.classList.add("shown"); }, 20);
          if (i === LINES.length - 1) finish();
        }, reduceMotion ? 0 : 450 * (i + 1));
      });
    });
  }

  function finish() {
    var badge = document.getElementById("vpn-badge");
    badge.textContent = "Fixed";
    badge.className = "badge fixed";
    document.getElementById("vpn-status").textContent = "Verified fixed";
    document.getElementById("count-immediate").textContent = "0";
    retest.textContent = "Verified fixed";
    document.querySelector(".score").classList.add("bump");
    animateScore(61, 74);
    var line = document.getElementById("score-line");
    line.setAttribute("points", line.getAttribute("points").replace(/300,49$/, "300,35"));
    var dot = document.getElementById("score-dot");
    dot.setAttribute("cy", "35");
    dot.classList.add("bump");
  }

  /* 6. Detection drill timeline: plays once when it scrolls into view. */
  var steps = Array.prototype.slice.call(document.querySelectorAll("#timeline li"));
  function play() {
    steps.forEach(function (step, i) {
      window.setTimeout(function () { step.classList.add("on"); }, reduceMotion ? 0 : 700 * i);
    });
  }
  if (steps.length) {
    if (reduceMotion || !("IntersectionObserver" in window)) {
      play();
    } else {
      var observer = new IntersectionObserver(function (entries) {
        if (entries.some(function (e) { return e.isIntersecting; })) {
          play();
          observer.disconnect();
        }
      }, { threshold: 0.4 });
      observer.observe(document.getElementById("timeline"));
    }
  }
})();
