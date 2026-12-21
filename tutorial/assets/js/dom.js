// DOM helpers. Text is always inserted as text nodes, never as HTML.
let terms = new Map();
let pop = null;

export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === false || v === null || v === undefined) continue;
    node.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of [].concat(children)) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}
export const clear = (node) => { while (node.firstChild) node.firstChild.remove(); };

// A small inline SVG drawn from fixed path data (never from content).
const SVG = "http://www.w3.org/2000/svg";
export function icon(name, cls = "icon") {
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 20 20");
  svg.setAttribute("class", cls);
  svg.setAttribute("aria-hidden", "true");
  (ICONS[name] || []).forEach((d) => {
    const p = document.createElementNS(SVG, "path");
    p.setAttribute("d", d);
    svg.append(p);
  });
  return svg;
}
const ICONS = {
  tip: ["M7.5 14.5h5", "M8.2 17h3.6", "M10 2.8a5 5 0 0 0-3 9c.6.5.9 1 .9 1.7h4.2c0-.7.3-1.2.9-1.7a5 5 0 0 0-3-9z"],
  warn: ["M10 3.2 2.6 16.3h14.8z", "M10 8.2v3.6", "M10 14v.2"],
  play: ["M6.5 4.2v11.6L16 10z"],
  check: ["M4.5 10.5l3.4 3.4 7.6-8"],
  arrow: ["M4 10h12", "M11 5l5 5-5 5"],
  back: ["M16 10H4", "M9 5l-5 5 5 5"],
  hand: ["M7 10V4.5a1.5 1.5 0 0 1 3 0V9", "M10 8.5V3.5a1.5 1.5 0 0 1 3 0V9", "M13 9V5.5a1.5 1.5 0 0 1 3 0v6c0 3.3-2.4 5.8-5.6 5.8-2.2 0-3.6-1-4.8-2.8L3.4 11a1.4 1.4 0 0 1 2.3-1.6L7 11"],
  eye: ["M1.8 10S5 4.5 10 4.5 18.2 10 18.2 10 15 15.5 10 15.5 1.8 10 1.8 10z", "M10 12.6a2.6 2.6 0 1 0 0-5.2 2.6 2.6 0 0 0 0 5.2z"],
  oops: ["M10 17.5a7.5 7.5 0 1 0 0-15 7.5 7.5 0 0 0 0 15z", "M10 6v4.6", "M10 13.6v.2"],
  quote: ["M4 9.5h4.5v5H4zM4 9.5C4 6.5 5.5 5 8 4.5", "M11.5 9.5H16v5h-4.5zM11.5 9.5c0-3 1.5-4.5 4-5"],
  external: ["M8 4H4v12h12v-4", "M11 3h6v6", "M17 3l-8 8"],
  menu: ["M3 5.5h14", "M3 10h14", "M3 14.5h14"],
  close: ["M5 5l10 10", "M15 5L5 15"],
  medal: ["M10 18a5 5 0 1 0 0-10 5 5 0 0 0 0 10z", "M7 8.6 4.5 2.5h3.6L10 6.4l1.9-3.9h3.6L13 8.6", "M10 10.6l.9 1.8 2 .3-1.5 1.4.4 2-1.8-1-1.8 1 .4-2-1.5-1.4 2-.3z"],
  video: ["M2.5 5.5h10.5v9H2.5z", "M13 8.5l4.5-2.5v8L13 11.5"],
  practice: ["M4 16l3.5-1 8.2-8.2a1.6 1.6 0 0 0-2.3-2.3L5.2 12.7z", "M12.3 5.6l2.3 2.3"],
  clock: ["M10 17.5a7.5 7.5 0 1 0 0-15 7.5 7.5 0 0 0 0 15z", "M10 6v4.2l2.8 1.8"],
  print: ["M5.5 7.5V3h9v4.5", "M5.5 14.5H3.5V8h13v6.5h-2", "M5.5 11.5h9V17h-9z"],
  download: ["M10 3v9.5", "M6 8.5l4 4 4-4", "M4 16.5h12"],
  flag: ["M5 17.5V3", "M5 3.5h9.5l-2 3.5 2 3.5H5"],
  route: ["M5 16.5a2 2 0 1 0 0-4 2 2 0 0 0 0 4z", "M15 7.5a2 2 0 1 0 0-4 2 2 0 0 0 0 4z", "M5 12.5V9.5a3 3 0 0 1 3-3h5"],
};

export function setGlossary(list) {
  terms = new Map();
  list.forEach((g) => { [g.term, ...(g.aliases || [])].forEach((name) => terms.set(name.toLowerCase(), g)); });
}
export const termOf = (name) => terms.get(String(name).toLowerCase());
export const slug = (s) => s.toLowerCase().normalize("NFD").replace(/[̀-ͯ]/g, "").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");

// Markup in content: "[[term]]" or "[[term|shown]]" opens the glossary; "{{Label}}" is the exact
// English label of a button or page in the application, shown as a chip.
const MARKUP = /\[\[([^|\]]+)(?:\|([^\]]+))?\]\]|\{\{([^}]+)\}\}/g;
export function rich(text, { links = true } = {}) {
  const frag = document.createDocumentFragment();
  if (!text) return frag;
  let last = 0;
  let m;
  MARKUP.lastIndex = 0;
  while ((m = MARKUP.exec(text))) {
    frag.append(text.slice(last, m.index));
    if (m[3]) frag.append(el("span", { class: "chip", lang: "en", translate: "no" }, m[3]));
    else {
      const entry = terms.get(m[1].toLowerCase());
      const shown = m[2] || m[1];
      if (entry && links) {
        const b = el("button", { type: "button", class: "term", "aria-describedby": "glossary-pop" }, shown);
        b.dataset.term = entry.term;
        frag.append(b);
      } else frag.append(shown);
    }
    last = MARKUP.lastIndex;
  }
  frag.append(text.slice(last));
  return frag;
}
export const plain = (text) => String(text || "").replace(MARKUP, (_, term, shown, label) => label || shown || term);

export function hidePop() { if (pop) pop.hidden = true; }
function showPop(button, moreLabel) {
  const g = terms.get(button.dataset.term.toLowerCase());
  if (!g) return;
  pop = pop || document.getElementById("glossary-pop");
  clear(pop);
  pop.append(el("b", {}, g.term), el("span", {}, rich(g.def, { links: false })));
  pop.append(el("a", { href: `#/glossary/${slug(g.term)}` }, `${moreLabel} →`));
  pop.hidden = false;
  const r = button.getBoundingClientRect();
  const w = Math.min(340, window.innerWidth - 24);
  const left = Math.min(Math.max(12, r.left), window.innerWidth - w - 12);
  const below = r.bottom + 8 + pop.offsetHeight < window.innerHeight;
  pop.style.setProperty("left", `${left}px`);
  pop.style.setProperty("top", `${below ? r.bottom + 8 : Math.max(8, r.top - pop.offsetHeight - 8)}px`);
}
export function setupPopover(moreLabel) {
  const label = () => moreLabel();
  document.addEventListener("mouseover", (e) => { const b = e.target.closest?.(".term"); if (b) showPop(b, label()); });
  document.addEventListener("mouseout", (e) => {
    if (e.target.closest?.(".term") && !e.relatedTarget?.closest?.(".glossary-pop")) hidePop();
  });
  document.addEventListener("focusin", (e) => {
    const b = e.target.closest?.(".term");
    if (b) showPop(b, label());
    else if (!e.target.closest?.(".glossary-pop")) hidePop();
  });
  document.addEventListener("click", (e) => {
    const b = e.target.closest?.(".term");
    if (b) { e.preventDefault(); showPop(b, label()); }
    else if (!e.target.closest?.(".glossary-pop")) hidePop();
  });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") hidePop(); });
  window.addEventListener("scroll", hidePop, { passive: true });
}
