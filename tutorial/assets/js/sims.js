// Guided simulations: faithful copies of key flows. Each step is checked before the next one opens.
import { el, rich, clear } from "./dom.js";

async function sha256(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function renderSim(box, sim, ctx) {
  const { t, shot, rectOf, lang } = ctx;
  const root = el("div", { class: "sim" });
  const left = el("div");
  const panel = el("div", { class: "sim-panel" });
  root.append(left, panel);
  box.append(el("p", { class: "muted" }, sim.intro), root);
  let index = 0;

  const feedback = (ok, text) => el("p", { class: `feedback ${ok ? "ok" : "no"}`, role: "status" }, text);
  const nextButton = (label = t("continue")) => {
    const b = el("button", { type: "button" }, `${label} →`);
    b.addEventListener("click", () => { index += 1; draw(); });
    return b;
  };

  function draw() {
    clear(left); clear(panel);
    const step = sim.steps[index];
    panel.append(el("p", { class: "sim-step" }, `${t("simIntro")} · ${t("stepOf", index + 1, sim.steps.length)}`), el("h3", {}, rich(step.text)));
    const kind = {
      choice, click, dns, accept, probe, files, hash, done,
    }[step.type];
    kind(step);
    const first = panel.querySelector("button, input, textarea");
    if (first && index > 0) first.focus({ preventScroll: true });
  }

  function choice(step) {
    step.options.forEach((o) => {
      const b = el("button", { type: "button", class: "answer" }, o.text);
      b.addEventListener("click", () => {
        panel.querySelectorAll(".feedback, .sim-next").forEach((n) => n.remove());
        b.classList.add(o.correct ? "right" : "wrong");
        panel.append(feedback(Boolean(o.correct), o.why));
        if (o.correct) { const n = nextButton(); n.classList.add("sim-next"); panel.append(n); n.focus(); }
      });
      panel.append(b);
    });
    left.append(ctx.notes);
  }

  function click(step) {
    const stage = shot(step.capture, `Breakwater screen for this step`);
    stage.classList.add("clickable");
    stage.setAttribute("tabindex", "0");
    stage.setAttribute("role", "application");
    stage.setAttribute("aria-label", lang === "es" ? "Captura: hacé clic donde corresponde, o Enter para la respuesta accesible" : "Screenshot: click the right place, or press Enter for the accessible answer");
    const target = rectOf(step.capture, step.target);
    const succeed = () => {
      stage.querySelectorAll(".target-flash, .hole").forEach((n) => n.remove());
      const hole = el("div", { class: "hole" });
      place(hole, target); stage.append(hole);
      panel.querySelectorAll(".feedback").forEach((n) => n.remove());
      panel.append(feedback(true, t("correct")), nextButton());
      panel.lastChild.focus();
    };
    stage.addEventListener("click", (e) => {
      const img = stage.querySelector("img").getBoundingClientRect();
      const x = ((e.clientX - img.left) / img.width) * 100, y = ((e.clientY - img.top) / img.height) * 100;
      const [tx, ty, tw, th] = target;
      if (x >= tx - 1.5 && x <= tx + tw + 1.5 && y >= ty - 2 && y <= ty + th + 2) succeed();
      else {
        panel.querySelectorAll(".feedback").forEach((n) => n.remove());
        panel.append(feedback(false, `${t("wrongSpot")}${t("hint")}${step.hint}`));
      }
    });
    stage.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); succeed(); } });
    left.append(stage);
    panel.append(el("p", { class: "help" }, lang === "es" ? "Con teclado: enfocá la captura y apretá Enter." : "Keyboard: focus the screenshot and press Enter."));
  }

  function dns(step) {
    const copyRow = el("div", { class: "copy-row" }, [el("code", {}, step.value)]);
    const copy = el("button", { type: "button", class: "ghost small-btn" }, t("copy"));
    copy.addEventListener("click", async () => { try { await navigator.clipboard.writeText(step.value); copy.textContent = t("copied"); } catch { /* manual copy */ } });
    copyRow.append(copy);
    const name = el("input", { id: "sim-name", autocomplete: "off", spellcheck: "false" });
    const type = el("select", { id: "sim-type" }, ["A", "CNAME", "MX", "TXT"].map((v) => el("option", { value: v }, v)));
    const value = el("input", { id: "sim-value", autocomplete: "off", spellcheck: "false" });
    const publish = el("button", { type: "button" }, t("publish"));
    const form = el("div", { class: "replica" }, [
      el("span", { class: "tag" }, lang === "es" ? "Panel de un proveedor de DNS (práctica) · example.com" : "A DNS provider's panel (practice) · example.com"),
      el("label", { for: "sim-name" }, `${t("name")} (_exposure-ownership)`), name,
      el("label", { for: "sim-type" }, t("type")), type,
      el("label", { for: "sim-value" }, t("value")), value, publish,
    ]);
    publish.addEventListener("click", () => {
      panel.querySelectorAll(".feedback, button.sim-next").forEach((n) => n.remove());
      const n = name.value.trim().replace(/\.example\.com\.?$/, "");
      const ok = n === step.name && type.value === "TXT" && value.value.trim().replace(/^"|"$/g, "") === step.value;
      panel.append(feedback(ok, ok ? t("recordOk") : t("recordBad")));
      if (ok) { const b = nextButton(); b.classList.add("sim-next"); panel.append(b); b.focus(); }
    });
    left.append(form);
    panel.append(el("p", {}, lang === "es" ? "Valor a publicar:" : "Value to publish:"), copyRow);
  }

  function accept() {
    const reason = el("textarea", { id: "sim-reason", rows: "3", maxlength: "2000" });
    const until = el("input", { id: "sim-until", type: "date" });
    const ask = el("button", { type: "button", class: "ghost" }, t("ask"));
    const form = el("div", { class: "replica" }, [
      el("span", { class: "tag" }, lang === "es" ? "Copia de la tarjeta Risk acceptance" : "Copy of the Risk acceptance card"),
      el("label", { for: "sim-reason" }, t("reason")), reason, el("label", { for: "sim-until" }, t("until")), until, ask,
    ]);
    ask.addEventListener("click", () => {
      panel.querySelectorAll(".feedback, button.sim-next").forEach((n) => n.remove());
      const days = (new Date(until.value) - new Date(new Date().toISOString().slice(0, 10))) / 86400000;
      if (reason.value.trim().length < 20) { panel.append(feedback(false, t("reasonShort"))); return; }
      if (!until.value || !(days > 0 && days <= 365)) { panel.append(feedback(false, t("dateBad"))); return; }
      panel.append(feedback(true, t("requested")));
      const b = nextButton(); b.classList.add("sim-next"); panel.append(b); b.focus();
    });
    left.append(form);
  }

  function probe(step) {
    const row = el("div", { class: "probe", role: "status" }, step.line.map((c) => el("span", {}, c)));
    left.append(el("div", { class: "replica" }, [el("span", { class: "tag" }, lang === "es" ? "Registro de sondas (copia)" : "Probe log (copy)"), row]));
    panel.append(el("p", {}, lang === "es" ? "Sin respuesta: el puerto ya no está abierto a internet." : "No answer: the port is no longer open to the internet."), nextButton());
  }

  function files(step) {
    const list = el("ul", { class: "files" });
    step.files.forEach((f) => {
      const b = el("button", { type: "button" }, `📄 ${f}`);
      b.addEventListener("click", () => {
        panel.querySelectorAll(".feedback, button.sim-next").forEach((n) => n.remove());
        const ok = f === step.answer;
        panel.append(feedback(ok, ok ? (lang === "es" ? "Exacto: manifest.json guarda tamaño y SHA-256 de cada archivo, y la cabeza de la cadena de auditoría." : "Exactly: manifest.json holds the size and SHA-256 of every file, and the audit chain's head.") : (lang === "es" ? "Ese es parte del contenido. Buscá el que lista los demás." : "That one is part of the content. Look for the one that lists the others.")));
        if (ok) { const n = nextButton(); n.classList.add("sim-next"); panel.append(n); n.focus(); }
      });
      list.append(el("li", {}, [b]));
    });
    left.append(el("div", { class: "replica" }, [el("span", { class: "tag" }, "breakwater-evidence.zip"), list]));
  }

  function hash(step) {
    const area = el("textarea", { id: "sim-file", rows: "4", spellcheck: "false" });
    area.value = step.content;
    const recorded = el("p", { class: "hash" });
    const current = el("p", { class: "hash" });
    const verdict = el("p", { role: "status" });
    left.append(el("div", { class: "replica" }, [
      el("label", { for: "sim-file" }, "report-summary.json"), area,
      el("span", { class: "tag" }, t("manifest")), recorded, el("span", { class: "tag" }, t("now")), current, verdict,
    ]));
    let original = "";
    const update = async () => {
      const h = await sha256(area.value);
      current.textContent = h;
      const same = h === original;
      current.className = `hash ${same ? "match" : "diff"}`;
      verdict.textContent = same ? t("matches") : t("differs");
      if (!same && !panel.querySelector(".sim-next")) {
        panel.append(feedback(true, lang === "es" ? "Un solo carácter cambió toda la huella: el auditor lo detecta con sha256sum -c." : "One character changed the whole fingerprint: an auditor catches it with sha256sum -c."));
        const n = nextButton(); n.classList.add("sim-next"); panel.append(n);
      }
    };
    sha256(step.content).then((h) => { original = h; recorded.textContent = h; recorded.className = "hash match"; update(); });
    area.addEventListener("input", update);
  }

  function done(step) {
    const stage = shot(step.capture, "Breakwater screen after the practice");
    const r = rectOf(step.capture, step.target);
    if (r) { const hole = el("div", { class: "hole" }); place(hole, r); stage.append(hole); }
    left.append(stage);
    panel.querySelector("h3").replaceWith(el("h3", {}, `✓ ${t("simDone")}`));
    panel.append(el("p", {}, rich(step.text)));
    const again = el("button", { type: "button", class: "ghost" }, t("simReset"));
    again.addEventListener("click", () => { index = 0; draw(); });
    panel.append(again);
  }

  draw();
}

function place(node, rect, pad = 0.7) {
  const [x, y, w, h] = rect;
  node.style.setProperty("left", `${Math.max(0, x - pad)}%`);
  node.style.setProperty("top", `${Math.max(0, y - pad * 1.6)}%`);
  node.style.setProperty("width", `${Math.min(100, w + 2 * pad)}%`);
  node.style.setProperty("height", `${Math.min(100, h + 3.2 * pad)}%`);
}
