// Draws the model with a path tracer in WebGL and hands the picture back as a PNG.
// It runs only on the maintainer's computer (render.py); the site gets the finished images.
import { SCENE, WARD } from "./scene.glsl.js";
import { VIEWS } from "./views.js";

let gl;
const pause = () => new Promise((r) => setTimeout(r, 4));
const compile = (type, src) => {
  const s = gl.createShader(type);
  gl.shaderSource(s, src);
  gl.compileShader(s);
  if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error(`shader: ${gl.getShaderInfoLog(s)} (error ${gl.getError()}, lost ${gl.isContextLost()})`);
  return s;
};
async function program(fs) {
  const p = gl.createProgram();
  gl.attachShader(p, compile(gl.VERTEX_SHADER, "#version 300 es\nvoid main(){vec2 p=vec2((gl_VertexID<<1)&2,gl_VertexID&2);gl_Position=vec4(p*2.-1.,0,1);}"));
  gl.attachShader(p, compile(gl.FRAGMENT_SHADER, fs));
  gl.linkProgram(p);
  const wait = gl.getExtension("KHR_parallel_shader_compile");
  while (wait && !gl.getProgramParameter(p, wait.COMPLETION_STATUS_KHR)) await pause();
  if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(p));
  return p;
}

// Everything written on the model: signs, envelopes, an invoice and the page nobody remembers.
async function decals() {
  const serif = new FontFace("Serif", "url(../src/fonts/newsreader.woff2)", { weight: "200 800" });
  const sans = new FontFace("Sans", "url(../src/fonts/public-sans.woff2)", { weight: "100 900" });
  for (const f of [serif, sans]) document.fonts.add(await f.load());
  const c = document.createElement("canvas");
  c.width = c.height = 2048;
  const x = c.getContext("2d");
  x.textAlign = "center";
  x.textBaseline = "middle";
  x.fillStyle = "#f6f1e4";
  x.font = "600 104px Serif";
  x.fillText("Shop", 512, 68);
  x.font = "700 104px Sans"; x.letterSpacing = "16px";
  x.fillText("STAFF ONLY", 520, 210);
  x.fillStyle = "#7a1c2b"; x.font = "800 170px Sans"; x.letterSpacing = "12px";
  x.fillText("DOCK 1", 512, 418);
  x.letterSpacing = "0px";
  // the forgotten page
  const y0 = 600;
  x.fillStyle = "#e9e0cb"; x.fillRect(0, y0, 1024, 585);
  x.fillStyle = "#57493d"; x.fillRect(0, y0, 1024, 92);
  ["#c26a5a", "#cda659", "#8f9a72"].forEach((k, i) => { x.fillStyle = k; x.beginPath(); x.arc(56 + i * 54, y0 + 46, 18, 0, 7); x.fill(); });
  x.fillStyle = "#cfc3aa"; x.beginPath(); x.roundRect(230, y0 + 20, 730, 52, 26); x.fill();
  x.fillStyle = "#6d5f50"; x.textAlign = "left"; x.font = "500 34px Sans"; x.fillText("status.example.com", 262, y0 + 48);
  x.fillStyle = "#5b4d41"; x.font = "600 100px Serif"; x.fillText("It works!", 70, y0 + 205);
  x.fillStyle = "#a99c85";
  [[640, 300], [780, 352], [520, 404]].forEach(([w, h]) => x.fillRect(74, y0 + h, w, 20));
  x.fillStyle = "#b9ad95"; x.fillRect(74, y0 + 470, 250, 62);
  x.globalAlpha = 0.16; x.fillStyle = "#4b3a2c";
  for (let i = 0; i < 26; i++) { x.beginPath(); x.ellipse((i * 397) % 1024, y0 + 585 - ((i * 53) % 90), 60 + ((i * 31) % 70), 14 + ((i * 17) % 40), 0, 0, 7); x.fill(); }
  x.globalAlpha = 1;
  // an envelope, seen from the back
  x.strokeStyle = "#b8a98a"; x.lineWidth = 9; x.lineJoin = "round";
  x.strokeRect(1106, 6, 388, 488);
  x.beginPath(); x.moveTo(1106, 6); x.lineTo(1300, 270); x.lineTo(1494, 6); x.stroke();
  x.fillStyle = "#8a2032"; x.beginPath(); x.arc(1300, 262, 40, 0, 7); x.fill();
  // an invoice
  x.fillStyle = "#7a1c2b"; x.fillRect(1136, 560, 120, 30);
  x.fillStyle = "#6f6355";
  for (let i = 0; i < 8; i++) { x.fillRect(1136, 640 + i * 38, 200 - ((i * 37) % 70), 13); x.fillRect(1400, 640 + i * 38, 54, 13); }
  x.fillStyle = "#2d2622"; x.fillRect(1330, 966, 124, 22);
  return c;
}

let prog;
let decal;
const U = (n) => gl.getUniformLocation(prog, n);
const written = decals();
// A new hold on the graphics card: at the start, and again if it stops halfway.
async function fresh(source) {
  gl = document.createElement("canvas").getContext("webgl2", { antialias: false });
  if (!gl) throw new Error("no graphics card");
  gl.getExtension("EXT_color_buffer_float");
  gl.getExtension("EXT_float_blend");
  prog = await program(source);
  decal = gl.createTexture();
  gl.bindTexture(gl.TEXTURE_2D, decal);
  gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL, false);
  gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, gl.RGBA, gl.UNSIGNED_BYTE, await written);
  gl.generateMipmap(gl.TEXTURE_2D);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
}

// The same outline, a little inside.
function inset(pts, by) {
  const n = pts.length;
  const side = (i) => { const [a, b] = [pts[i], pts[(i + 1) % n]]; const l = Math.hypot(b[0] - a[0], b[1] - a[1]); const d = [(b[0] - a[0]) / l, (b[1] - a[1]) / l]; return { p: [a[0] - d[1] * by, a[1] + d[0] * by], d }; };
  return pts.map((_, i) => {
    const [e, f] = [side((i + n - 1) % n), side(i)];
    const t = ((f.p[0] - e.p[0]) * f.d[1] - (f.p[1] - e.p[1]) * f.d[0]) / (e.d[0] * f.d[1] - e.d[1] * f.d[0]);
    return [e.p[0] + e.d[0] * t, e.p[1] + e.d[1] * t];
  });
}

const MODES = { day: 0, sky: 1, night: 2, data: 3 };
const GAIN = { day: 0.8, sky: 0.98, night: 1.25 };

function canvas(W, H) {
  const tex = gl.createTexture();
  gl.bindTexture(gl.TEXTURE_2D, tex);
  gl.texStorage2D(gl.TEXTURE_2D, 1, gl.RGBA32F, W, H);
  const fb = gl.createFramebuffer();
  gl.bindFramebuffer(gl.FRAMEBUFFER, fb);
  gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, tex, 0);
  gl.viewport(0, 0, W, H);
  gl.clearColor(0, 0, 0, 0);
  gl.clear(gl.COLOR_BUFFER_BIT);
  return { fb, tex };
}

window.draw = async (name, mode, width, passes) => {
  const v = VIEWS[name];
  const W = width;
  const H = Math.round((width * v.h) / v.w);
  const far = [99, 99];
  // From pixels of the drawing to the ground, y = 0.
  const at = ([px, py]) => [(px - v.w / 2) / v.unit, (py - v.h / 2) / v.unit / Math.sin(v.el)];
  const pad = (list, n, empty) => [...list, ...Array(n).fill(empty)].slice(0, n).flat();
  const setup = () => {
    gl.useProgram(prog);
    gl.uniform2f(U("uRes"), W, H);
    gl.uniform3f(U("uView"), v.w / 2 / v.unit, v.h / 2 / v.unit, v.el);
    gl.uniform1i(U("uMode"), MODES[mode]);
    gl.uniform2fv(U("uPoly"), v.edge.map(at).flat());
    gl.uniform2fv(U("uFence"), inset(v.edge.map(at), 0.12).flat());
    gl.uniform4fv(U("uObj"), v.things.map(([x, y, turn, size]) => [...at([x, y]), turn, size]).flat());
    gl.uniform4fv(U("uTree"), pad(v.trees.map(([x, y, s], i) => [...at([x, y]), s, (i * 0.618) % 1]), 14, [99, 99, 1, 0]));
    gl.uniform1i(U("uTank"), v.tank ? 1 : 0);
    gl.uniform1i(U("uTrees"), v.trees.length);
    gl.uniform2fv(U("uRoad"), pad(v.road.map((p) => (p ? at(p) : far)), 12, far));
    gl.uniform4fv(U("uLamp"), pad(v.lamps.map(([x, y, s]) => [...at([x, y]), s, 0]), 2, [99, 99, 0, 0]));
  };
  const n = mode === "data" ? 1 : passes;
  return picture(W, H, n, mode, await trace(SCENE, setup, W, H, n));
};
// Adds up the passes in short parts. A part that the card didn't finish is drawn again.
async function trace(source, setup, W, H, n) {
  const total = new Float32Array(W * H * 4);
  const px = new Float32Array(W * H * 4);
  const spot = new Float32Array(4);
  let misses = 0;
  if (gl) gl = null;
  for (let first = 0; first < n; ) {
    const part = Math.min(40, n - first);
    if (!gl) { await fresh(source); setup(); }
    const { fb, tex } = canvas(W, H);
    gl.bindTexture(gl.TEXTURE_2D, decal);
    gl.useProgram(prog);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE);
    gl.enable(gl.SCISSOR_TEST);
    // In bands, waiting for each, so that nothing holds the graphics card for long.
    const band = Math.ceil(H / 4);
    for (let i = 0; i < part && !gl.isContextLost(); i++) {
      gl.uniform1i(U("uFrame"), first + i);
      for (let y = 0; y < H; y += band) {
        gl.scissor(0, y, W, band);
        gl.drawArrays(gl.TRIANGLES, 0, 3);
        gl.readPixels(0, y, 1, 1, gl.RGBA, gl.FLOAT, spot);
      }
      await pause();
    }
    gl.disable(gl.SCISSOR_TEST);
    px.fill(0);
    gl.readPixels(0, 0, W, H, gl.RGBA, gl.FLOAT, px);
    const middle = (Math.floor(H / 2) * W + Math.floor(W / 2)) * 4 + 3;
    const whole = !gl.isContextLost() && (source === WARD || Math.abs(px[middle] - part) < 0.5);
    if (whole) {
      for (let k = 0; k < px.length; k++) total[k] += px[k];
      first += part;
      gl.deleteFramebuffer(fb);
      gl.deleteTexture(tex);
    } else {
      if (++misses > 12) throw new Error("the graphics card keeps stopping");
      gl = null;
      await new Promise((done) => setTimeout(done, 1500));
    }
  }
  console.log(`${n} passes, ${misses} parts drawn again`);
  return total;
}
function picture(W, H, n, mode, px) {
  const out = new Uint8ClampedArray(W * H * 4);
  const k = GAIN[mode] || 1;
  const tone = (c) => { const e = c * k; const s = e < 0.7 ? e : 0.7 + 0.3 * (1 - Math.exp(-(e - 0.7) / 0.3)); return 255 * s ** (1 / 2.2); };
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
    const a = ((H - 1 - y) * W + x) * 4;
    const b = (y * W + x) * 4;
    if (mode === "data") { for (let c = 0; c < 3; c++) out[b + c] = Math.round(px[a + c] * 255); out[b + 3] = 255; continue; }
    const al = px[a + 3] / n;
    for (let c = 0; c < 3; c++) out[b + c] = al > 0.002 ? tone(px[a + c] / n / al) : 0;
    out[b + 3] = al * 255;
  }
  const c2 = document.createElement("canvas");
  c2.width = W;
  c2.height = H;
  c2.getContext("2d").putImageData(new ImageData(out, W, H), 0, 0);
  return c2.toDataURL("image/png");
}

// The mark, from the same drawing the whole site uses.
window.drawWard = async (size, passes) => {
  const page = new DOMParser().parseFromString(await (await fetch("../src/components/Sprite.astro")).text(), "text/html");
  const lines = [...page.querySelector("#i-ward").querySelectorAll("path")].map((el) => {
    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    path.setAttribute("d", el.getAttribute("d"));
    const n = Math.max(3, Math.ceil(path.getTotalLength() / 1.8));
    const pts = Array.from({ length: n + 1 }, (_, i) => path.getPointAtLength((path.getTotalLength() * i) / n));
    return { eye: el.classList.contains("ward-eye"), seg: pts.slice(1).map((b, i) => [pts[i].x, pts[i].y, b.x, b.y]) };
  });
  const eye = lines.filter((l) => l.eye).flatMap((l) => l.seg);
  const all = [...eye, ...lines.filter((l) => !l.eye).flatMap((l) => l.seg)];
  if (all.length > 220) throw new Error(`${all.length} pieces: too many`);
  const setup = () => {
    gl.useProgram(prog);
    gl.uniform2f(U("uRes"), size, size);
    gl.uniform4fv(U("uSeg"), all.flat());
    gl.uniform1i(U("uDark"), eye.length);
    gl.uniform1i(U("uRing"), all.length - lines.at(-1).seg.length);
    gl.uniform1i(U("uCount"), all.length);
  };
  return picture(size, size, passes, "ward", await trace(WARD, setup, size, size, passes));
};
window.isReady = true;
