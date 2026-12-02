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
    if (c === null || c === undefined) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}
export const clear = (node) => { while (node.firstChild) node.firstChild.remove(); };

export function setGlossary(list) {
  terms = new Map();
  list.forEach((g) => { [g.term, ...(g.aliases || [])].forEach((name) => terms.set(name.toLowerCase(), g)); });
}
export const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-");

// "[[term]]" or "[[term|shown text]]" becomes a glossary button; everything else is text.
export function rich(text) {
  const frag = document.createDocumentFragment();
  if (!text) return frag;
  const re = /\[\[([^|\]]+)(?:\|([^\]]+))?\]\]/g;
  let last = 0, m;
  while ((m = re.exec(text))) {
    frag.append(text.slice(last, m.index));
    const entry = terms.get(m[1].toLowerCase());
    const shown = m[2] || m[1];
    if (entry) {
      const b = el("button", { type: "button", class: "term", "aria-describedby": "glossary-pop" }, shown);
      b.dataset.term = entry.term;
      frag.append(b);
    } else frag.append(shown);
    last = re.lastIndex;
  }
  frag.append(text.slice(last));
  return frag;
}

export function hidePop() { if (pop) pop.hidden = true; }
function showPop(button) {
  const g = terms.get(button.dataset.term.toLowerCase());
  if (!g) return;
  pop = pop || document.getElementById("glossary-pop");
  while (pop.firstChild) pop.firstChild.remove();
  pop.append(el("b", {}, g.term), g.def);
  if (g.analogy) pop.append(el("em", {}, `≈ ${g.analogy}`));
  pop.append(el("a", { href: `#/glossary/${slug(g.term)}` }, "→"));
  pop.hidden = false;
  const r = button.getBoundingClientRect();
  const w = Math.min(320, window.innerWidth - 24);
  const left = Math.min(Math.max(12, r.left), window.innerWidth - w - 12);
  const below = r.bottom + 8 + pop.offsetHeight < window.innerHeight;
  pop.style.setProperty("left", `${left}px`);
  pop.style.setProperty("top", `${below ? r.bottom + 8 : Math.max(8, r.top - pop.offsetHeight - 8)}px`);
}
document.addEventListener("mouseover", (e) => { const b = e.target.closest?.(".term"); if (b) showPop(b); });
document.addEventListener("mouseout", (e) => { if (e.target.closest?.(".term") && !e.relatedTarget?.closest?.(".glossary-pop")) hidePop(); });
document.addEventListener("focusin", (e) => { const b = e.target.closest?.(".term"); if (b) showPop(b); else if (!e.target.closest?.(".glossary-pop")) hidePop(); });
document.addEventListener("click", (e) => { const b = e.target.closest?.(".term"); if (b) { e.preventDefault(); showPop(b); } else if (!e.target.closest?.(".glossary-pop")) hidePop(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") hidePop(); });
