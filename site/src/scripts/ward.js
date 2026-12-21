/* The ward on the first screen. Your ground starts in the dark except for what you already know.
   Put the ward somewhere and what is near it shows, and stays on the plan. Outside your ground it
   sees nothing: that is the rule of the whole project. */
const root = document.getElementById("ward");
const field = root.querySelector(".ward-field");
const pin = document.getElementById("ward-pin");
const say = document.getElementById("ward-say");
const count = document.getElementById("ward-count");
const next = document.getElementById("ward-next");
const live = document.getElementById("ward-live");
const small = window.matchMedia("(max-width: 760px)");
const still = window.matchMedia("(prefers-reduced-motion: reduce)");
const total = Number(root.dataset.total);

// The same outlines as the two drawings, as percentages of the field.
const outline = (points, w, h) => points.map(([x, y]) => [(x / w) * 100, (y / h) * 100]);
const WIDE = outline([[150, 64], [700, 38], [1060, 92], [1100, 300], [1010, 468], [420, 488], [120, 398]], 1200, 520);
const SMALL = outline([[22, 44], [250, 24], [342, 76], [346, 420], [304, 572], [58, 584], [14, 330]], 360, 600);

const things = [...root.querySelectorAll(".ward-thing")].map((el) => ({
  el,
  known: el.classList.contains("is-known"),
  name: el.querySelector("b").textContent,
  note: el.querySelector(".ward-note").textContent,
}));
// The stylesheet says where each thing stands.
const spot = (t) => [(t.el.offsetLeft / field.offsetWidth) * 100, (t.el.offsetTop / field.offsetHeight) * 100];
let x = 50;
let y = 50;

function yours(px, py) {
  const shape = small.matches ? SMALL : WIDE;
  let inside = false;
  for (let i = 0, j = shape.length - 1; i < shape.length; j = i++) {
    const [xi, yi] = shape[i];
    const [xj, yj] = shape[j];
    if (yi > py !== yj > py && px < ((xj - xi) * (py - yi)) / (yj - yi) + xi) inside = !inside;
  }
  return inside;
}

function write(strong, text) {
  const b = document.createElement("b");
  b.textContent = strong;
  say.replaceChildren(b, ` ${text}`);
}

function put(nx, ny, quiet) {
  x = Math.max(2, Math.min(98, nx));
  y = Math.max(4, Math.min(96, ny));
  root.style.setProperty("--x", `${x}%`);
  root.style.setProperty("--y", `${y}%`);
  const mine = yours(x, y);
  root.classList.toggle("is-outside", !mine);
  if (!mine) {
    write("That ground isn't yours, so the ward sees nothing.", "Pinkward only looks at what you prove belongs to you.");
    return;
  }
  const box = field.getBoundingClientRect();
  const sight = parseFloat(getComputedStyle(root).getPropertyValue("--sight"));
  let fresh = null;
  for (const t of things) {
    const [tx, ty] = spot(t);
    const near = Math.hypot(((tx - x) / 100) * box.width, ((ty - y) / 100) * box.height * 1.25) < sight * 0.92;
    t.el.classList.toggle("is-lit", near);
    if (near && !t.known && !t.el.classList.contains("is-seen")) {
      t.el.classList.add("is-seen");
      fresh = t;
    }
  }
  const found = things.filter((t) => t.el.classList.contains("is-seen")).length;
  count.textContent = `${found} of ${total} found`;
  if (found === total) {
    write("That's the whole ground.", "You knew about two of these. Anyone could have found the other five.");
    next.textContent = "Start again";
    root.classList.add("is-done");
  } else if (fresh) {
    write(`${fresh.name}.`, `${fresh.note}.`);
  } else if (!quiet) {
    const lit = things.find((t) => t.el.classList.contains("is-lit"));
    if (lit) write(`${lit.name}.`, `${lit.note}.`);
    else write("Nothing here.", "Keep looking.");
  }
}

function speak() {
  live.textContent = `${say.textContent} ${count.textContent}.`;
}

function start() {
  things.forEach((t) => t.el.classList.remove("is-seen", "is-lit"));
  root.classList.remove("is-done");
  next.textContent = "Find the next one";
  put(small.matches ? 50 : 56, small.matches ? 35 : 49, true);
  write("You know about the shop and the mail.", "Move the ward to see what else answers from your ground.");
}

field.addEventListener("pointerdown", (e) => {
  if (e.button) return;
  const box = field.getBoundingClientRect();
  const move = (ev) => put(((ev.clientX - box.left) / box.width) * 100, ((ev.clientY - box.top) / box.height) * 100);
  const drag = e.target.closest("#ward-pin");
  if (drag || e.pointerType === "mouse") {
    e.preventDefault();
    root.classList.add("is-moving");
    field.setPointerCapture(e.pointerId);
    field.addEventListener("pointermove", move);
    const stop = () => {
      field.removeEventListener("pointermove", move);
      root.classList.remove("is-moving");
      speak();
    };
    field.addEventListener("pointerup", stop, { once: true });
    field.addEventListener("pointercancel", stop, { once: true });
    pin.focus({ preventScroll: true });
    if (!drag) move(e);
  }
});
// On a touch screen a tap puts the ward there, and a swipe still scrolls the page.
field.addEventListener("click", (e) => {
  if (e.detail === 0 || e.pointerType === "mouse" || e.target.closest("#ward-pin")) return;
  const box = field.getBoundingClientRect();
  put(((e.clientX - box.left) / box.width) * 100, ((e.clientY - box.top) / box.height) * 100);
  speak();
});
pin.addEventListener("keydown", (e) => {
  const step = { ArrowLeft: [-5, 0], ArrowRight: [5, 0], ArrowUp: [0, -7], ArrowDown: [0, 7] }[e.key];
  if (!step) return;
  e.preventDefault();
  put(x + step[0], y + step[1]);
  speak();
});
next.addEventListener("click", () => {
  if (root.classList.contains("is-done")) { start(); speak(); return; }
  const left = things.filter((t) => !t.known && !t.el.classList.contains("is-seen"));
  left.sort((a, b) => Math.hypot(spot(a)[0] - x, spot(a)[1] - y) - Math.hypot(spot(b)[0] - x, spot(b)[1] - y));
  const [tx, ty] = spot(left[0]);
  put(tx + (tx > 50 ? -7 : 7), ty - 2);
  speak();
});
small.addEventListener("change", start);

root.classList.add("is-live");
pin.hidden = false;
root.querySelector(".ward-tools").hidden = false;
start();
// One look by itself, so the idea is clear before anybody touches it.
if (!still.matches) {
  let touched = false;
  const touch = () => { touched = true; };
  root.addEventListener("pointerdown", touch, { once: true });
  root.addEventListener("focusin", touch, { once: true });
  window.setTimeout(() => {
    if (touched) return;
    const vpn = spot(things.find((t) => t.el.dataset.id === "vpn"));
    put(vpn[0] + 4, vpn[1] - 4);
  }, 1400);
}
