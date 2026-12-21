// Guided practice: faithful copies of key flows, with made-up data. Each step is checked before
// the next one opens. Nothing here talks to Pinkward or to any other system.
import { el, rich, clear, icon } from "./dom.js";
import { t, shot, rectOf, place } from "./state.js";

async function sha256(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
const today = () => new Date(new Date().toISOString().slice(0, 10));
const daysUntil = (value) => (new Date(value) - today()) / 86400000;

export function renderSim(box, sim) {
  const root = el("div", { class: "sim" });
  const left = el("div", { class: "sim-left" });
  const panel = el("div", { class: "sim-panel" });
  root.append(left, panel);
  box.append(el("p", { class: "sim-intro" }, [icon("practice", "icon"), el("span", {}, rich(sim.intro))]), root);
  let index = 0;

  const feedback = (ok, text) => el("p", { class: `feedback ${ok ? "ok" : "no"}`, role: "status" }, rich(text));
  const clean = () => panel.querySelectorAll(".feedback, .sim-next").forEach((n) => n.remove());
  const advance = (focus = true) => {
    const b = el("button", { type: "button", class: "sim-next" }, [t("continue"), icon("arrow")]);
    b.addEventListener("click", () => { index += 1; draw(); });
    panel.append(b);
    if (focus) b.focus({ preventScroll: true });
  };

  function draw() {
    clear(left); clear(panel);
    const step = sim.steps[index];
    const dots = el("ol", { class: "sim-dots", "aria-hidden": "true" }, sim.steps.map((_, k) => el("li", { class: k < index ? "done" : k === index ? "now" : null })));
    panel.append(el("p", { class: "sim-step" }, [`${t("simIntro")} · ${t("stepOf", index + 1, sim.steps.length)}`]), dots);
    if (step.type !== "done") panel.append(el("h3", {}, rich(step.text)));
    STEPS[step.type](step);
    root.classList.toggle("solo", !left.childNodes.length);
    if (index > 0) panel.querySelector("button:not(.term), input, textarea")?.focus({ preventScroll: true });
  }

  function choice(step) {
    step.options.forEach((o) => {
      const b = el("button", { type: "button", class: "answer" }, [el("span", { class: "mark", "aria-hidden": "true" }), el("span", {}, rich(o.text, { links: false }))]);
      b.addEventListener("click", () => {
        clean();
        panel.querySelectorAll(".answer").forEach((x) => x.classList.remove("picked"));
        b.classList.add("picked", o.correct ? "right" : "wrong");
        panel.append(feedback(Boolean(o.correct), o.why));
        if (o.correct) advance();
      });
      panel.append(b);
    });
  }

  function click(step) {
    const stage = shot(step.capture, t("simShot"), true);
    stage.classList.add("clickable");
    stage.setAttribute("tabindex", "0");
    stage.setAttribute("role", "button");
    stage.setAttribute("aria-label", t("shotLabel"));
    const target = rectOf(step.capture, step.target) || [0, 0, 100, 100];
    let solved = false;
    const succeed = () => {
      if (solved) return;
      solved = true;
      stage.querySelectorAll(".hole").forEach((n) => n.remove());
      const hole = el("div", { class: "hole found" });
      place(hole, target);
      stage.append(hole);
      clean();
      panel.append(feedback(true, t("correct")));
      advance();
    };
    stage.addEventListener("click", (e) => {
      if (solved) return;
      const img = stage.querySelector("img").getBoundingClientRect();
      const x = ((e.clientX - img.left) / img.width) * 100;
      const y = ((e.clientY - img.top) / img.height) * 100;
      const [tx, ty, tw, th] = target;
      if (x >= tx - 1.5 && x <= tx + tw + 1.5 && y >= ty - 2 && y <= ty + th + 2) succeed();
      else {
        clean();
        const miss = el("span", { class: "miss", "aria-hidden": "true" });
        miss.style.setProperty("left", `${x}%`); miss.style.setProperty("top", `${y}%`);
        stage.append(miss);
        setTimeout(() => miss.remove(), 900);
        panel.append(el("p", { class: "feedback no", role: "status" }, [t("wrongSpot"), el("b", {}, t("hint")), rich(step.hint)]));
      }
    });
    stage.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); succeed(); } });
    left.append(stage);
    panel.append(el("p", { class: "help" }, t("keyboardShot")));
  }

  function dns(step) {
    const copy = el("button", { type: "button", class: "ghost small" }, t("copy"));
    copy.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(step.value); copy.textContent = t("copied"); } catch { /* copy by hand */ }
    });
    const name = el("input", { id: "sim-name", autocomplete: "off", spellcheck: "false" });
    const type = el("select", { id: "sim-type" }, ["A", "CNAME", "MX", "TXT"].map((v) => el("option", { value: v }, v)));
    const value = el("input", { id: "sim-value", autocomplete: "off", spellcheck: "false" });
    const publish = el("button", { type: "button" }, t("publish"));
    left.append(el("div", { class: "replica" }, [
      el("span", { class: "tag" }, t("dnsPanel")),
      el("label", { for: "sim-name" }, `${t("name")} (${step.name})`), name,
      el("label", { for: "sim-type" }, t("type")), type,
      el("label", { for: "sim-value" }, t("value")), value, publish,
    ]));
    publish.addEventListener("click", () => {
      clean();
      const n = name.value.trim().replace(/\.example\.com\.?$/, "");
      const ok = n === step.name && type.value === "TXT" && value.value.trim().replace(/^"|"$/g, "") === step.value;
      panel.append(feedback(ok, ok ? t("recordOk") : t("recordBad")));
      if (ok) advance();
    });
    panel.append(el("p", {}, t("valueToPublish")), el("div", { class: "copy-row" }, [el("code", {}, step.value), copy]));
  }

  function accept() {
    const reason = el("textarea", { id: "sim-reason", rows: "3", maxlength: "2000" });
    const until = el("input", { id: "sim-until", type: "date" });
    const ask = el("button", { type: "button" }, t("ask"));
    left.append(el("div", { class: "replica" }, [
      el("span", { class: "tag" }, t("acceptCard")),
      el("label", { for: "sim-reason" }, t("reason")), reason,
      el("label", { for: "sim-until" }, t("until")), until, ask,
    ]));
    ask.addEventListener("click", () => {
      clean();
      const days = daysUntil(until.value);
      if (reason.value.trim().length < 20) { panel.append(feedback(false, t("reasonShort"))); return; }
      if (!until.value || !(days > 0 && days <= 365)) { panel.append(feedback(false, t("dateBad"))); return; }
      panel.append(feedback(true, t("requested")));
      advance();
    });
  }

  function probe(step) {
    const row = el("div", { class: "probe" }, step.line.map((c) => el("span", {}, c)));
    left.append(el("div", { class: "replica" }, [el("span", { class: "tag" }, t("probeLog")), row]));
    panel.append(el("p", { class: "feedback ok", role: "status" }, t("probeAfter")));
    advance(false);
  }

  function files(step) {
    const list = el("ul", { class: "files" });
    step.files.forEach((f) => {
      const b = el("button", { type: "button", class: "file" }, [el("span", { class: "file-icon", "aria-hidden": "true" }), el("code", {}, f)]);
      b.addEventListener("click", () => {
        clean();
        const ok = f === step.answer;
        list.querySelectorAll("button").forEach((x) => x.classList.remove("right", "wrong"));
        b.classList.add(ok ? "right" : "wrong");
        panel.append(feedback(ok, ok ? step.right : step.wrong));
        if (ok) advance();
      });
      list.append(el("li", {}, [b]));
    });
    left.append(el("div", { class: "replica" }, [el("span", { class: "tag" }, t("packName")), list]));
  }

  function hash(step) {
    const area = el("textarea", { id: "sim-file", rows: "4", spellcheck: "false" });
    area.value = step.content;
    const recorded = el("p", { class: "hash" });
    const current = el("p", { class: "hash" });
    const verdict = el("p", { class: "verdict", role: "status" });
    left.append(el("div", { class: "replica" }, [
      el("label", { for: "sim-file" }, "report-summary.json"), area,
      el("span", { class: "tag" }, t("manifest")), recorded,
      el("span", { class: "tag" }, t("now")), current, verdict,
    ]));
    let original = "";
    const update = async () => {
      const h = await sha256(area.value);
      current.textContent = h;
      const same = h === original;
      current.className = `hash ${same ? "match" : "diff"}`;
      verdict.textContent = same ? t("matches") : t("differs");
      verdict.className = `verdict ${same ? "ok" : "no"}`;
      if (!same && !panel.querySelector(".sim-next")) {
        panel.append(feedback(true, t("hashExplain")));
        advance(false);
      }
    };
    sha256(step.content).then((h) => { original = h; recorded.textContent = h; recorded.className = "hash match"; update(); });
    area.addEventListener("input", update);
  }

  // Attack paths: pick the one fix that breaks every chain.
  function chain(step) {
    const status = el("ul", { class: "chains" });
    const draw = (picked) => {
      clear(status);
      step.chains.forEach((c) => {
        const broken = picked && c.members.includes(picked);
        status.append(el("li", { class: broken ? "broken" : picked ? "stands" : null }, [
          el("span", { class: "chain-name", lang: "en" }, c.name),
          picked ? el("span", { class: `badge ${broken ? "tone-green" : "tone-red"}` }, broken ? t("chainBroken") : t("chainStands")) : null,
        ]));
      });
    };
    draw(null);
    const nodes = el("div", { class: "nodes", role: "group", "aria-label": t("pickFix") });
    step.nodes.forEach((n) => {
      const b = el("button", { type: "button", class: "node", "aria-pressed": "false", lang: "en" }, n.label);
      b.addEventListener("click", () => {
        clean();
        nodes.querySelectorAll("button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
        draw(n.id);
        panel.append(feedback(Boolean(n.correct), n.why));
        if (n.correct) advance();
      });
      nodes.append(b);
    });
    left.append(el("div", { class: "replica" }, [el("span", { class: "tag" }, t("chainsTitle")), status]));
    panel.append(el("p", { class: "label" }, t("pickFix")), nodes);
  }

  // Consultants: the least access, a purpose and an end date.
  function grant(step) {
    const levels = el("fieldset", { class: "levels" }, [el("legend", {}, t("access"))]);
    step.levels.forEach((lv, k) => {
      const id = `sim-level-${lv.id}`;
      levels.append(el("label", { class: "level", for: id }, [
        el("input", { type: "radio", name: "sim-level", id, value: lv.id, checked: k === step.levels.length - 1 || null }),
        el("span", {}, [el("b", { lang: "en" }, lv.label), el("span", { class: "help" }, lv.help)]),
      ]));
    });
    const purpose = el("input", { id: "sim-purpose", autocomplete: "off", maxlength: "200" });
    const until = el("input", { id: "sim-grant-until", type: "date" });
    const give = el("button", { type: "button" }, t("grantButton"));
    left.append(el("div", { class: "replica" }, [
      el("span", { class: "tag" }, t("grantCard")), levels,
      el("label", { for: "sim-purpose" }, t("purpose")), purpose,
      el("label", { for: "sim-grant-until" }, t("grantUntil")), until, give,
    ]));
    give.addEventListener("click", () => {
      clean();
      const level = levels.querySelector("input:checked")?.value;
      const days = daysUntil(until.value);
      if (level !== step.answer) { panel.append(feedback(false, step.wrongLevel)); return; }
      if (purpose.value.trim().length < 10) { panel.append(feedback(false, t("purposeShort"))); return; }
      if (!until.value || !(days > 0)) { panel.append(feedback(false, t("dateBad"))); return; }
      if (days > step.maxDays) { panel.append(feedback(false, t("grantTooLong", step.maxDays))); return; }
      if (days > step.longDays) { panel.append(feedback(false, step.long)); return; }
      panel.append(feedback(true, step.ok));
      advance();
    });
  }

  function done(step) {
    const stage = shot(step.capture, t("simAfter"), true);
    const r = rectOf(step.capture, step.target);
    if (r) { const hole = el("div", { class: "hole found" }); place(hole, r); stage.append(hole); }
    left.append(stage);
    panel.append(el("h3", { class: "sim-done" }, [icon("check", "icon"), t("simDone")]), el("p", {}, rich(step.text)));
    const again = el("button", { type: "button", class: "ghost" }, t("simReset"));
    again.addEventListener("click", () => { index = 0; draw(); });
    panel.append(again);
  }

  const STEPS = { choice, click, dns, accept, probe, files, hash, chain, grant, done };
  draw();
}
