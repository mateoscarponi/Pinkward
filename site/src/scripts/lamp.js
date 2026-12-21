/* The light of the ward, drawn on the pictures of the model (see model/). Each pixel knows which way
   its surface faces and how high it is, so a lamp can move over the ground and throw real shadows.
   It draws only when something changes. */
const VERT = "#version 300 es\nout vec2 v;void main(){vec2 p=vec2((gl_VertexID<<1)&2,gl_VertexID&2);v=vec2(p.x,1.-p.y);gl_Position=vec4(p*2.-1.,0,1);}";
const FRAG = `#version 300 es
precision highp float;
uniform sampler2D night, sky, data, day;
uniform vec3 view;   // half width and half height in units, elevation of the camera
uniform vec3 lamp;   // on the ground, and how bright
uniform float sun;
uniform vec3 seen[7];
in vec2 v; out vec4 o;
const float BASE = -.36;
vec3 lin(vec3 c){ return pow(c, vec3(2.2)); }
float high(vec2 uv){ return textureLod(data, uv, 0.).b * 1.76 + BASE; }
void main(){
  vec4 n4 = texture(night, v, -.6);
  if (n4.a < .004) { o = vec4(0); return; }
  vec3 dark = lin(n4.rgb / n4.a);
  vec3 col = dark;
  vec4 d = textureLod(data, v, 0.);
  float ce = cos(view.z), se = sin(view.z);
  if (d.b > .15 && sun < 1.) {
    vec3 n = vec3(d.r * 2. - 1., 0., d.g * 2. - 1.); n.y = sqrt(max(0., 1. - dot(n, n)));
    vec2 s = vec2(v.x * 2. - 1., 1. - v.y * 2.) * view.xy;
    vec3 p; p.y = d.b * 1.76 + BASE; p.x = s.x; p.z = (p.y * ce - s.y) / se;
    vec3 base = lin(texture(sky, v, -.6).rgb / n4.a);
    float flat_ = length(p.xz - lamp.xy);
    float pool = 1. - smoothstep(.3, 2.25, flat_);
    if (pool > 0. && lamp.z > 0.) {
      float dots = fract(52.9829189 * fract(dot(gl_FragCoord.xy, vec2(.06711056, .00583715))));
      vec3 mid = vec3(lamp.x, 1.5, lamp.y) - p;
      float lit = 0.;
      for (int i = 0; i < 8; i++) {
        float a = (float(i) + dots) * .7854;
        vec3 l = mid + vec3(cos(a), 0., sin(a)) * .13;
        float open = 1.;
        for (int k = 0; k < 20; k++) {
          float t = (float(k) + .25 + dots * .75) / 20.; t *= t;
          vec3 q = p + n * .05 + l * t;
          if (q.y > 1.42) break;
          vec2 uv = vec2(q.x, q.y * ce - q.z * se) / view.xy; uv = vec2(uv.x * .5 + .5, .5 - uv.y * .5);
          float top = high(uv), over = top - q.y;
          // Low things (the fence, the grass) are too thin to throw a clean shadow.
          if (top > .28 && over > .06 && over < .6) { open = 0.; break; }
        }
        lit += open;
      }
      lit /= 8.;
      float r2 = dot(mid, mid);
      float face = max(dot(n, mid) / sqrt(r2), 0.);
      vec3 warm = vec3(1., .90, .76), rim = vec3(1., .80, .70);
      col += base * mix(rim, warm, pool) * lamp.z * (pool * .30 + pool * pool * (3. - 2. * pool) * lit * face * 5.4 / (.8 + r2));
    }
    // What was found stays a little lit.
    for (int i = 0; i < 7; i++) if (seen[i].z > 0.) {
      float k = 1. - smoothstep(.3, 1.25, length(p.xz - seen[i].xy));
      col += base * vec3(1., .88, .74) * k * seen[i].z * .17 * (.5 + .5 * n.y);
    }
  }
  if (sun > 0.) col = mix(col, lin(texture(day, v, -.6).rgb / n4.a), sun);
  col = min(col, vec3(1.));
  o = vec4(pow(col, vec3(1. / 2.2)) * n4.a, n4.a);
}`;

const picture = (src) => new Promise((done, fail) => {
  const img = new Image();
  img.onload = () => done(img);
  img.onerror = fail;
  img.src = src;
});

/** @returns {Promise<{draw: Function, show: Function, lighten: Function}|null>} null when the browser can't do it. */
export async function lamp(canvas) {
  const gl = canvas.getContext("webgl2", { alpha: true, antialias: false, premultipliedAlpha: true, powerPreference: "low-power" });
  if (!gl) return null;
  const program = gl.createProgram();
  for (const [type, text] of [[gl.VERTEX_SHADER, VERT], [gl.FRAGMENT_SHADER, FRAG]]) {
    const shader = gl.createShader(type);
    gl.shaderSource(shader, text);
    gl.compileShader(shader);
    gl.attachShader(program, shader);
  }
  gl.linkProgram(program);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return null;
  gl.useProgram(program);
  const at = (name) => gl.getUniformLocation(program, name);
  const names = ["night", "sky", "data", "day"];
  names.forEach((name, i) => gl.uniform1i(at(name), i));
  const kept = new Map();
  let view = null;
  let share = 1;

  // Puts the four pictures of one drawing (wide or small) on the graphics card.
  async function show(key, sources, shape) {
    if (!kept.has(key)) {
      const images = await Promise.all(names.map((name) => picture(sources[name])));
      kept.set(key, images.map((img, i) => {
        const tex = gl.createTexture();
        gl.activeTexture(gl.TEXTURE0 + i);
        gl.bindTexture(gl.TEXTURE_2D, tex);
        gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL, true);
        gl.pixelStorei(gl.UNPACK_COLORSPACE_CONVERSION_WEBGL, gl.NONE);
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, img);
        const data = names[i] === "data";
        if (!data) gl.generateMipmap(gl.TEXTURE_2D);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, data ? gl.LINEAR : gl.LINEAR_MIPMAP_LINEAR);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
        return tex;
      }));
    }
    kept.get(key).forEach((tex, i) => { gl.activeTexture(gl.TEXTURE0 + i); gl.bindTexture(gl.TEXTURE_2D, tex); });
    view = shape;
    gl.uniform3f(at("view"), shape.w / 2 / shape.unit, shape.h / 2 / shape.unit, shape.el);
  }
  const ground = (px, py) => [(px - view.w / 2) / view.unit, (py - view.h / 2) / view.unit / Math.sin(view.el)];

  /** x and y in pixels of the drawing; seen: [x, y, how much] for each thing. */
  function draw({ x, y, power, sun, seen }) {
    if (!view || gl.isContextLost()) return;
    const width = Math.round(Math.min(2400, canvas.clientWidth * Math.min(window.devicePixelRatio || 1, 2)) * share);
    const height = Math.round((width * view.h) / view.w);
    if (canvas.width !== width || canvas.height !== height) { canvas.width = width; canvas.height = height; }
    gl.viewport(0, 0, width, height);
    gl.uniform3f(at("lamp"), ...ground(x, y), power);
    gl.uniform1f(at("sun"), sun);
    gl.uniform3fv(at("seen"), seen.flatMap(([sx, sy, k]) => [...ground(sx, sy), k]));
    gl.drawArrays(gl.TRIANGLES, 0, 3);
  }
  /** Fewer pixels, for a computer that can't keep up. */
  const lighten = () => { share = Math.max(0.4, share * 0.7); };
  return { draw, show, lighten };
}
