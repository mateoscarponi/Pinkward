// The video of a lesson: real screens, captions on by default, chapters, speed, and a transcript
// beside it that follows the video and jumps to any sentence.
import { el, clear, icon } from "./dom.js";
import { state, t } from "./state.js";

export function parseVtt(text) {
  const cues = [];
  const toSec = (s) => s.split(":").reduce((a, v) => a * 60 + parseFloat(v), 0);
  text.replace(/\r/g, "").split("\n\n").forEach((block) => {
    const lines = block.trim().split("\n");
    const k = lines.findIndex((l) => l.includes("-->"));
    if (k < 0) return;
    const [a, b] = lines[k].split("-->").map((s) => toSec(s.trim().split(" ")[0]));
    cues.push({ start: a, end: b, text: lines.slice(k + 1).join(" ") });
  });
  return cues;
}
const fmt = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;
const SPEEDS = [0.75, 1, 1.25, 1.5];

export function videoSlide(box, slide) {
  const id = slide.video;
  const lang = state.lang;
  const base = `content/captions/${id}`;
  box.append(el("h2", { id: "slide-title" }, slide.title), el("p", { class: "lead" }, t("videoLead")));

  const video = el("video", { controls: true, preload: "metadata", playsinline: true, poster: `media/video/${id}.jpg`, width: 1920, height: 1080 });
  const source = el("source", { src: `media/video/${id}.webm`, type: "video/webm" });
  const track = el("track", { kind: "captions", src: `${base}.${lang}.vtt`, srclang: lang, label: lang === "es" ? "Español" : "English", default: true });
  video.append(source, track, el("track", { kind: "chapters", src: `${base}.chapters.${lang}.vtt`, srclang: lang, label: t("chapters") }));
  const frame = el("div", { class: "video-frame" }, [video]);
  const missing = () => { clear(frame); frame.append(el("div", { class: "missing-video" }, [icon("video", "icon big"), el("p", {}, t("missingVideo"))])); };
  source.addEventListener("error", missing);
  track.addEventListener("load", () => { track.track.mode = "showing"; });
  video.addEventListener("loadedmetadata", () => { if (video.textTracks[0]) video.textTracks[0].mode = "showing"; });

  const speeds = el("div", { class: "speeds", role: "group", "aria-label": t("speed") }, [el("span", { class: "label" }, t("speed"))]);
  SPEEDS.forEach((s) => {
    const b = el("button", { type: "button", class: "pill", "aria-pressed": String(s === 1) }, `${s}×`);
    b.addEventListener("click", () => {
      video.playbackRate = s;
      speeds.querySelectorAll("button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    });
    speeds.append(b);
  });
  const download = el("a", { class: "download", href: `${base}.${lang}.txt`, download: `pinkward-${id}-${lang}.txt` }, [icon("download"), t("download")]);
  const main = el("div", { class: "video-main" }, [frame, el("div", { class: "video-bar" }, [speeds, download])]);

  const chapters = el("ol", { class: "chapters" });
  const transcript = el("ol", { class: "transcript", "aria-label": t("transcript") });
  const side = el("aside", { class: "video-side" }, [
    el("h3", {}, t("chapters")), chapters,
    el("h3", {}, t("transcript")), transcript,
  ]);
  box.append(el("div", { class: "video-wrap" }, [main, side]));

  const jump = (start) => { video.currentTime = start + 0.05; video.play().catch(() => {}); };
  let marks = [];
  let lines = [];
  fetch(`${base}.chapters.${lang}.vtt`).then((r) => (r.ok ? r.text() : "")).then((txt) => {
    marks = parseVtt(txt).map((c) => {
      const b = el("button", { type: "button" }, [el("time", {}, fmt(c.start)), el("span", {}, c.text)]);
      b.addEventListener("click", () => jump(c.start));
      chapters.append(el("li", {}, [b]));
      return { ...c, button: b };
    });
  }).catch(() => {});
  fetch(`${base}.${lang}.vtt`).then((r) => (r.ok ? r.text() : "")).then((txt) => {
    lines = parseVtt(txt).map((c) => {
      const b = el("button", { type: "button" }, [el("time", {}, fmt(c.start)), el("span", {}, c.text)]);
      b.addEventListener("click", () => jump(c.start));
      transcript.append(el("li", {}, [b]));
      return { ...c, button: b };
    });
  }).catch(() => {});

  video.addEventListener("timeupdate", () => {
    const now = video.currentTime;
    marks.forEach((m, k) => {
      const end = marks[k + 1] ? marks[k + 1].start : Infinity;
      m.button.setAttribute("aria-current", String(now >= m.start && now < end));
    });
    lines.forEach((c) => {
      const on = now >= c.start && now < c.end;
      if (on && !c.button.classList.contains("now")) {
        const top = c.button.parentNode.offsetTop;
        if (top < transcript.scrollTop || top > transcript.scrollTop + transcript.clientHeight - c.button.offsetHeight) {
          transcript.scrollTo({ top: Math.max(0, top - 12), behavior: "smooth" });
        }
      }
      c.button.classList.toggle("now", on);
    });
  });
}
