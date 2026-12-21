/* The ward on the first screen. Your ground is a model at night, lit only where you already look.
   Bring the ward near something and it shows, and stays a little lit. Outside your ground it
   sees nothing: that is the rule of the whole project. */
import { VIEWS } from "../../model/views.js";
import { lamp } from "./lamp.js";

const root = document.getElementById("ward");
const pictures = JSON.parse(root.dataset.pictures);
const field = root.querySelector(".ward-field");
const pin = document.getElementById("ward-pin");
const say = document.getElementById("ward-say");
const count = document.getElementById("ward-count");
const next = document.getElementById("ward-next");
const live = document.getElementById("ward-live");
const small = window.matchMedia("(max-width: 760px)");
const still = window.matchMedia("(prefers-reduced-motion: reduce)");
const total = Number(root.dataset.total);

let view = VIEWS[small.matches ? "small" : "wide"];
const things = [...root.querySelectorAll(".ward-thing")].map((el, i) => ({
  el,
  i,
  known: el.classList.contains("is-known"),
  name: el.querySelector("b").textContent,
  note: el.querySelector(".ward-note").textContent,
  glow: 0,
}));
// Where a thing stands, and how far apart two points are on the ground (the camera looks from above).
const spot = (t) => [(view.things[t.i][0] / view.w) * 100, (view.things[t.i][1] / view.h) * 100];
const apart = (ax, ay, bx, by) => Math.hypot(((ax - bx) / 100) * view.w, (((ay - by) / 100) * view.h) / Math.sin(view.el)) / view.unit;
const REACH = 1.5;
let x = 50;
let y = 50;

// What the light is doing now, on its way to where it should be.
const now = { x: 50, y: 50, power: 0, sun: 0 };
let light = null;
let mine = true;
let frame = 0;
let before = 0;
let slow = 0;
const calm = () => still.matches || document.documentElement.classList.contains("fx-calm");
function tick(time) {
  const dt = Math.min(0.05, (time - before) / 1000 || 0.016);
  slow = time - before > 42 ? slow + 1 : 0;
  if (slow > 6) { light?.lighten(); slow = 0; }
  before = time;
  const jump = calm();
  let moving = false;
  const go = (from, to, speed, close) => {
    if (jump || Math.abs(to - from) < close) return to;
    moving = true;
    return from + (to - from) * (1 - Math.exp(-dt * speed));
  };
  const pace = root.classList.contains("is-moving") ? 16 : 4.6;
  const done = root.classList.contains("is-done");
  now.x = go(now.x, x, pace, 0.02);
  now.y = go(now.y, y, pace, 0.02);
  now.power = go(now.power, mine && !done ? 1 : 0, 6, 0.005);
  now.sun = go(now.sun, done ? 1 : 0, 2.4, 0.004);
  for (const t of things) t.glow = go(t.glow, t.known || t.el.classList.contains("is-seen") ? 1 : 0, 3, 0.01);
  root.style.setProperty("--x", `${now.x}%`);
  root.style.setProperty("--y", `${now.y}%`);
  light?.draw({
    x: (now.x / 100) * view.w,
    y: (now.y / 100) * view.h,
    power: now.power,
    sun: now.sun,
    seen: things.map((t) => [view.things[t.i][0], view.things[t.i][1], t.known ? 0 : t.glow]),
  });
  frame = moving ? requestAnimationFrame(tick) : 0;
}
function wake() {
  if (frame) return;
  before = performance.now();
  frame = requestAnimationFrame(tick);
}

function yours(px, py) {
  const shape = view.edge.map(([ex, ey]) => [(ex / view.w) * 100, (ey / view.h) * 100]);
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
  mine = yours(x, y);
  root.classList.toggle("is-outside", !mine);
  wake();
  if (!mine) {
    things.forEach((t) => t.el.classList.remove("is-lit"));
    write("That ground isn't yours, so the ward sees nothing.", "Pinkward only looks at what you prove belongs to you.");
    return;
  }
  let fresh = null;
  for (const t of things) {
    const [tx, ty] = spot(t);
    const near = apart(tx, ty, x, y) < REACH;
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
    [x, y] = small.matches ? [50, 79] : [51.5, 89];
    wake();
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
  if (small.matches) put(50, 51, true);
  else put(54.5, 50.5, true);
  write("You know about the shop and the mail.", "Move the ward to see what else answers from your ground.");
}

const follow = (e) => {
  const box = field.getBoundingClientRect();
  put(((e.clientX - box.left) / box.width) * 100, ((e.clientY - box.top) / box.height) * 100);
};
let found = 0;
const tell = () => {
  const n = things.filter((t) => t.el.classList.contains("is-seen")).length;
  if (n !== found) speak();
  found = n;
};
// With a mouse the light follows the pointer. On a touch screen the ward is dragged.
field.addEventListener("pointermove", (e) => {
  if (e.pointerType !== "mouse" || root.classList.contains("is-done")) return;
  root.classList.add("is-moving");
  follow(e);
  tell();
});
field.addEventListener("pointerleave", () => root.classList.remove("is-moving"));
pin.addEventListener("pointerdown", (e) => {
  if (e.pointerType === "mouse") return;
  e.preventDefault();
  root.classList.add("is-moving");
  pin.setPointerCapture(e.pointerId);
  pin.addEventListener("pointermove", follow);
  const stop = () => {
    pin.removeEventListener("pointermove", follow);
    root.classList.remove("is-moving");
    speak();
  };
  pin.addEventListener("pointerup", stop, { once: true });
  pin.addEventListener("pointercancel", stop, { once: true });
});
// The label for the keyboard shows only when the keyboard brought you here.
let typed = false;
window.addEventListener("keydown", () => { typed = true; }, true);
window.addEventListener("pointerdown", () => { typed = false; pin.classList.remove("is-keys"); }, true);
pin.addEventListener("focus", () => pin.classList.toggle("is-keys", typed));
pin.addEventListener("blur", () => pin.classList.remove("is-keys"));
// On a touch screen a tap puts the ward there, and a swipe still scrolls the page.
field.addEventListener("click", (e) => {
  if (e.detail === 0 || e.pointerType === "mouse" || e.target.closest("#ward-pin")) return;
  follow(e);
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
  if (small.matches) put(tx + (tx > 50 ? -20 : 20), ty + 7);
  else put(tx + (tx > 50 ? -7.5 : 7.5), ty + 6);
  speak();
});
async function scene() {
  const key = small.matches ? "small" : "wide";
  view = VIEWS[key];
  if (light) await light.show(key, pictures[key], view);
  wake();
}
small.addEventListener("change", () => { scene(); start(); });
new ResizeObserver(wake).observe(field);

root.classList.add("is-live");
pin.hidden = false;
root.querySelector(".ward-tools").hidden = false;
start();
Object.assign(now, { x, y });
// Without WebGL the stylesheet shows the day through a soft hole.
const flat = () => { light = null; root.classList.remove("is-drawn"); root.classList.add("is-flat"); };
const canvas = document.getElementById("ward-lamp");
canvas.addEventListener("webglcontextlost", flat);
lamp(canvas).then(async (made) => {
  if (!made) { flat(); return; }
  light = made;
  await scene();
  root.classList.add("is-drawn");
}).catch(flat);
// One look by itself, so the idea is clear before anybody touches it.
if (!still.matches) {
  let touched = false;
  const touch = () => { touched = true; };
  root.addEventListener("pointerdown", touch, { once: true });
  field.addEventListener("pointermove", touch, { once: true });
  root.addEventListener("focusin", touch, { once: true });
  window.setTimeout(() => {
    if (touched) return;
    const vpn = spot(things.find((t) => t.el.dataset.id === "vpn"));
    put(vpn[0] + (small.matches ? 20 : 8), vpn[1] + 5);
  }, 1800);
}
