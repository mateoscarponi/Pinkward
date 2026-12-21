"""Record one tutorial video from a script of beats.

A beat is one caption (in English and Spanish) and the actions that go with it: open a page,
move the visible cursor to an element and highlight it, click, type, scroll, wait. The recorder
plays the beats in a 1920x1080 browser, takes the page's frames from Chrome's screencast with the
browser's own timestamps, and writes, next to the video:

* ``content/captions/<id>.<lang>.vtt``: the captions, written by hand in the script, timed by the
  recording itself so they always match;
* ``content/captions/<id>.chapters.<lang>.vtt``: one chapter per beat that names one;
* ``content/captions/<id>.<lang>.txt``: the transcript to download;
* ``media/video/<id>.webm`` and the poster ``media/video/<id>.jpg``.

The pages never show anything personal: the browser has no profile, and the recorded window is the
page only (no address bar or tabs). Pinkward must be a throwaway copy (``preview_server.py``).
"""

from __future__ import annotations

import base64
import contextlib
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import TUTORIAL, arguments, launch

SIZE = {"width": 1920, "height": 1080}
CAPTIONS = TUTORIAL / "content" / "captions"
VIDEO = TUTORIAL / "media" / "video"

# A visible cursor and a highlight box, drawn inside the page (videos do not show the real cursor).
OVERLAY = """
(() => {
  const store = sessionStorage;
  const read = key => JSON.parse(store.getItem(key) || 'null');
  // A short CSS path to an element, so a page that reloads by itself can find it again.
  window.__bwPath = el => {
    const parts = [];
    for (let n = el; n && n.nodeType === 1 && n !== document.body; n = n.parentElement) {
      if (n.id && !n.id.startsWith('bw-')) { parts.unshift('#' + CSS.escape(n.id)); break; }
      let part = n.localName + [...n.classList].map(c => '.' + CSS.escape(c)).join('');
      const twins = [...n.parentElement.children].filter(s => s.localName === n.localName);
      if (twins.filter(s => s.matches(part)).length > 1) {
        part += ':nth-of-type(' + (twins.indexOf(n) + 1) + ')';
      }
      parts.unshift(part);
    }
    return parts.join(' > ');
  };
  const install = () => {
    if (document.getElementById('bw-cursor')) return;
    const c = document.createElement('div'); c.id = 'bw-cursor';
    Object.assign(c.style, {position:'fixed', left:'0px', top:'0px', width:'22px', height:'22px',
      marginLeft:'-4px', marginTop:'-2px', zIndex:2147483647, pointerEvents:'none',
      transition:'transform 80ms ease'});
    c.innerHTML = '<svg viewBox="0 0 24 24" width="22" height="22"><path d="M3 2l7 19 2.6-7.4L20 11z" fill="#fff" stroke="#1f1e1c" stroke-width="1.6" stroke-linejoin="round"/></svg>';
    const ring = document.createElement('div'); ring.id = 'bw-ring';
    Object.assign(ring.style, {position:'fixed', width:'34px', height:'34px', borderRadius:'50%',
      border:'3px solid #3071a1', zIndex:2147483646, pointerEvents:'none', opacity:'0',
      transform:'translate(-50%,-50%) scale(.4)', transition:'opacity 400ms, transform 400ms'});
    const box = document.createElement('div'); box.id = 'bw-box';
    Object.assign(box.style, {position:'fixed', zIndex:2147483645, pointerEvents:'none', opacity:'0',
      border:'3px solid #3071a1', borderRadius:'12px', boxShadow:'0 0 0 9999px rgba(31,30,28,.30)',
      transition:'all 450ms cubic-bezier(.2,.7,.2,1)'});
    document.documentElement.append(box, ring, c);
    const pos = read('bw-pos');
    if (pos) { c.style.left = pos[0] + 'px'; c.style.top = pos[1] + 'px'; } else { c.style.opacity = '0'; }
    // A page that reloads by itself (a running test) finds the highlighted element again, even
    // when the page moved (a message at the top is gone after the first load).
    const place = () => {
      const t = read('bw-target');
      if (!t) return;
      const el = t.path ? document.querySelector(t.path) : null;
      const r = el ? el.getBoundingClientRect() : null;
      const rect = r && r.width ? [r.left - 8, r.top - 8, r.width + 16, r.height + 16] : t.rect;
      const ease = box.style.transition; box.style.transition = 'none';
      Object.assign(box.style, {left: rect[0] + 'px', top: rect[1] + 'px', width: rect[2] + 'px',
        height: rect[3] + 'px', opacity: '1'});
      requestAnimationFrame(() => requestAnimationFrame(() => { box.style.transition = ease; }));
      if (r && r.width) {
        const x = r.left + t.dx, y = r.top + t.dy;
        c.style.left = x + 'px'; c.style.top = y + 'px'; c.style.opacity = '1';
        store.setItem('bw-pos', JSON.stringify([x, y]));
      }
    };
    place();
    addEventListener('load', place);
    addEventListener('mousemove', e => {
      c.style.left = e.clientX + 'px'; c.style.top = e.clientY + 'px'; c.style.opacity = '1';
      store.setItem('bw-pos', JSON.stringify([e.clientX, e.clientY]));
    }, true);
    addEventListener('mousedown', e => {
      ring.style.left = e.clientX + 'px'; ring.style.top = e.clientY + 'px';
      ring.style.opacity = '1'; ring.style.transform = 'translate(-50%,-50%) scale(1)';
      c.style.transform = 'scale(.85)';
      setTimeout(() => { ring.style.opacity = '0'; ring.style.transform = 'translate(-50%,-50%) scale(1.6)'; c.style.transform = ''; }, 260);
    }, true);
  };
  if (document.readyState === 'loading') addEventListener('DOMContentLoaded', install); else install();
})();
"""
SHOW_BOX = """([x, y, w, h, path, dx, dy]) => {
  const r = [x - 8, y - 8, w + 16, h + 16];
  sessionStorage.setItem('bw-target', JSON.stringify({path, rect: r, dx, dy}));
  const b = document.getElementById('bw-box'); if (!b) return;
  Object.assign(b.style, {left: r[0] + 'px', top: r[1] + 'px', width: r[2] + 'px',
    height: r[3] + 'px', opacity: '1'});
}"""
OFF_SCREEN = "el => { const r = el.getBoundingClientRect(); return r.top < 70 || r.bottom > innerHeight - 24; }"
TO_MIDDLE = """el => { const r = el.getBoundingClientRect(), room = innerHeight - 160;
  const top = r.height > room ? r.top + scrollY - 90 : r.top + scrollY - (innerHeight - r.height) / 2;
  window.scrollTo({top: Math.max(0, top), behavior: 'smooth'}); }"""


@dataclass
class Beat:
    en: str
    es: str
    actions: list = field(default_factory=list)  # [(verb, argument), ...]
    hold: float = 4.4  # seconds the caption stays after the actions
    chapter: tuple[str, str] | None = None  # (English, Spanish) chapter title
    poster: bool = False


class Player:
    def __init__(self, page, base: str):
        self.page, self.base = page, base
        self.x, self.y = 960, 540

    def reveal(self, target) -> None:
        """Bring an element that is not fully on screen to the middle, smoothly."""
        with contextlib.suppress(Exception):
            if target.evaluate(OFF_SCREEN):
                self.clear()
                target.evaluate(TO_MIDDLE)
                self.page.wait_for_timeout(900)

    def move(self, selector: str, *, click=False, highlight=True):
        target = self.page.locator(selector).first
        target.wait_for(state="visible", timeout=8000)
        self.reveal(target)
        box = target.bounding_box()
        if not box:
            return
        tx, ty = box["x"] + min(box["width"] / 2, 120), box["y"] + min(box["height"] / 2, 24)
        with contextlib.suppress(Exception):  # where the cursor is drawn now (a reload may move it)
            drawn = self.page.evaluate(
                "() => JSON.parse(sessionStorage.getItem('bw-pos') || 'null')"
            )
            if drawn:
                self.x, self.y = drawn
        if highlight:
            with contextlib.suppress(Exception):
                path = target.evaluate("el => window.__bwPath ? window.__bwPath(el) : ''")
                where = [box["x"], box["y"], box["width"], box["height"]]
                self.page.evaluate(SHOW_BOX, [*where, path, tx - box["x"], ty - box["y"]])
        steps = 28
        for k in range(1, steps + 1):
            f = k / steps
            ease = 1 - (1 - f) ** 3
            self.page.mouse.move(self.x + (tx - self.x) * ease, self.y + (ty - self.y) * ease)
            self.page.wait_for_timeout(16)
        self.x, self.y = tx, ty
        if click:
            self.page.wait_for_timeout(250)
            self.clear()
            self.page.mouse.down()
            self.page.mouse.up()
            self.page.wait_for_timeout(400)  # a click that navigates has started by now
            self.page.wait_for_load_state("networkidle")

    def clear(self):
        # A page that is navigating has no box to hide.
        with contextlib.suppress(Exception):
            self.page.evaluate(
                """() => { sessionStorage.removeItem('bw-target');
                const b = document.getElementById('bw-box'); if (b) b.style.opacity = '0'; }"""
            )

    def run(self, verb, arg):
        page = self.page
        if verb == "goto":
            self.clear()
            page.goto(self.base + arg)
            page.wait_for_load_state("networkidle")
            page.mouse.move(self.x, self.y)
        elif verb == "point":
            self.move(arg)
        elif verb == "click":
            self.move(arg, click=True)
        elif verb == "type":
            selector, text = arg
            self.move(selector, click=True, highlight=False)
            page.locator(selector).first.press_sequentially(text, delay=28)
        elif verb == "fill":
            selector, text = arg
            page.locator(selector).first.fill(text)
        elif verb == "select":
            selector, value = arg
            self.move(selector, highlight=False)
            page.locator(selector).first.select_option(value)
        elif verb == "check":
            self.move(arg, highlight=False)
            page.locator(arg).first.check()
        elif verb == "scroll":
            self.clear()
            page.locator(arg).first.evaluate(
                "el => window.scrollTo({top: el.getBoundingClientRect().top + scrollY - 90, behavior: 'smooth'})"
            )
            page.wait_for_timeout(900)
        elif verb == "top":
            self.clear()
            page.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
            page.wait_for_timeout(700)
        elif verb == "clear":
            self.clear()
        elif verb == "wait":
            page.wait_for_timeout(int(arg * 1000))
        elif verb == "call":
            self.clear()
            arg(page, self.base)
        else:
            raise ValueError(verb)


def stamp(seconds: float) -> str:
    ms = round(seconds * 1000)
    h, ms = divmod(ms, 3_600_000)
    m, ms = divmod(ms, 60_000)
    s, ms = divmod(ms, 1000)
    return f"{h:02}:{m:02}:{s:02}.{ms:03}"


def write_tracks(video_id: str, timeline: list[tuple[Beat, float, float]]) -> None:
    CAPTIONS.mkdir(parents=True, exist_ok=True)
    for lang in ("en", "es"):
        cues, chapters, text = ["WEBVTT", ""], ["WEBVTT", ""], []
        starts = [s for _, s, _ in timeline]
        for k, (beat, start, end) in enumerate(timeline):
            caption = getattr(beat, lang)
            cues += [str(k + 1), f"{stamp(start)} --> {stamp(end)}", caption, ""]
            text.append(caption)
            if beat.chapter:
                later = [
                    s
                    for s, (b, _, _) in zip(starts, timeline, strict=True)
                    if s > start and b.chapter
                ]
                chapter_end = later[0] if later else timeline[-1][2]
                title = beat.chapter[0 if lang == "en" else 1]
                chapters += [
                    f"c{len(chapters)}",
                    f"{stamp(start)} --> {stamp(chapter_end)}",
                    title,
                    "",
                ]
        tracks = {
            f"{video_id}.{lang}.vtt": "\n".join(cues),
            f"{video_id}.chapters.{lang}.vtt": "\n".join(chapters),
            f"{video_id}.{lang}.txt": "\n\n".join(text) + "\n",
        }
        for name, body in tracks.items():
            (CAPTIONS / name).write_text(body, encoding="utf-8", newline="\n")


FPS = 18


def ffmpeg() -> str:
    """An ffmpeg with the VP8 encoder: the system's, or the one Playwright installs."""
    found = shutil.which("ffmpeg")
    if found:
        return found
    roots = [os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "")]
    roots += [
        str(Path(os.environ.get("LOCALAPPDATA", "")) / "ms-playwright"),
        str(Path.home() / ".cache" / "ms-playwright"),
        str(Path.home() / "Library" / "Caches" / "ms-playwright"),
    ]
    for root in filter(None, roots):
        for candidate in sorted(Path(root).glob("ffmpeg-*/ffmpeg*"), reverse=True):
            if candidate.is_file():
                return str(candidate)
    raise SystemExit("No ffmpeg found: install one, or run 'playwright install ffmpeg'.")


class Screencast:
    """The page's frames from Chrome's screencast, each saved with the browser's timestamp.

    Playwright's own video rounds every frame to whole 1/25 s steps, which drifts by seconds over a
    long video. Keeping the real timestamps lets the encoder and the captions share one clock.
    """

    def __init__(self, context, page, folder: Path):
        self.folder = folder
        self.raw: list[tuple[float | None, float, Path]] = []  # (painted, received, file)
        self._last, self._path = "", folder / "none.jpg"
        self.session = context.new_cdp_session(page)
        self.session.on("Page.screencastFrame", self._frame)
        self.session.send(
            "Page.startScreencast",
            {
                "format": "jpeg",
                "quality": 92,
                "everyNthFrame": 1,
                "maxWidth": SIZE["width"],
                "maxHeight": SIZE["height"],
            },
        )

    def _frame(self, params) -> None:
        received = time.time()
        if params["data"] != self._last:  # a still page sends the same picture again and again
            self._last = params["data"]
            self._path = self.folder / f"{len(self.raw):06}.jpg"
            self._path.write_bytes(base64.b64decode(params["data"]))
        self.raw.append((params.get("metadata", {}).get("timestamp"), received, self._path))
        with contextlib.suppress(Exception):
            self.session.send("Page.screencastFrameAck", {"sessionId": params["sessionId"]})

    def stop(self) -> None:
        with contextlib.suppress(Exception):
            self.session.send("Page.stopScreencast")

    @property
    def frames(self) -> list[tuple[float, Path]]:
        """Each frame with the time it was painted, on the clock of ``time.time()``.

        The browser stamps a frame when it is painted; Python only sees it when Playwright hands
        the event over. The median gap between the two clocks moves the browser's stamps onto
        Python's clock, so the captions (timed by Python) and the frames line up.
        """
        gaps = sorted(received - painted for painted, received, _ in self.raw if painted)
        gap = gaps[len(gaps) // 2] if gaps else 0.0
        return [
            (painted + gap if painted else received, path) for painted, received, path in self.raw
        ]

    def encode(self, start: float, end: float, target: Path) -> float:
        """Write the frames between ``start`` and ``end`` as a VP8 video; return its length."""
        frames = [(stamp, path) for stamp, path in self.frames if stamp < end]
        if not frames:
            raise SystemExit("The screencast sent no frames.")
        command = [
            ffmpeg(), "-loglevel", "error", "-y",
            "-f", "image2pipe", "-framerate", str(FPS), "-c:v", "mjpeg", "-i", "pipe:0",
            "-an", "-c:v", "libvpx", "-b:v", "420k", "-crf", "14", "-qmin", "0", "-qmax", "48",
            "-deadline", "good", "-cpu-used", "1", "-auto-alt-ref", "1", "-lag-in-frames", "16",
            "-pix_fmt", "yuv420p", str(target),
        ]  # fmt: skip
        process = subprocess.Popen(command, stdin=subprocess.PIPE)  # noqa: S603 (fixed command)
        written, path, data = 0, None, b""
        for k, (_, frame) in enumerate(frames):
            until = (frames[k + 1][0] if k + 1 < len(frames) else end) - start
            if frame != path:
                path, data = frame, frame.read_bytes()
            while written / FPS < until:  # this frame stays on screen until the next one
                process.stdin.write(data)
                written += 1
        process.stdin.close()
        if process.wait():
            raise SystemExit(f"ffmpeg failed on {target.name}")
        return written / FPS


def record(video_id: str, beats: list[Beat], *, setup=None) -> int:
    """Play ``beats`` and save the video, its poster and its captions."""
    from playwright.sync_api import sync_playwright

    args = arguments(f"Record the {video_id} video")
    VIDEO.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix="bw-record-"))
    try:
        with sync_playwright() as playwright:
            browser = launch(playwright, args)
            if setup:  # state the video needs, prepared off camera
                context = browser.new_context(viewport=SIZE)
                setup(context.new_page(), args.base_url)
                context.close()
            context = browser.new_context(
                viewport=SIZE, color_scheme="light", reduced_motion="no-preference"
            )
            context.add_init_script(OVERLAY)
            page = context.new_page()
            player = Player(page, args.base_url)
            page.goto(args.base_url + "/orgs/")
            page.wait_for_load_state("networkidle")
            screencast = Screencast(context, page, workdir)
            page.mouse.move(player.x, player.y)  # a first frame: the cursor appears
            page.wait_for_timeout(600)
            timeline = []
            for beat in beats:
                start = time.time()
                for verb, arg in beat.actions:
                    player.run(verb, arg)
                page.wait_for_timeout(int(beat.hold * 1000))
                if beat.poster:
                    page.screenshot(path=str(VIDEO / f"{video_id}.jpg"), type="jpeg", quality=80)
                timeline.append((beat, start, time.time()))
            player.clear()
            page.wait_for_timeout(500)
            end = time.time()
            screencast.stop()
            context.close()
            browser.close()
        frames = screencast.frames
        origin = frames[0][0] if frames else end
        timeline = [(beat, max(0.0, a - origin), b - origin) for beat, a, b in timeline]
        length = screencast.encode(origin, end, VIDEO / f"{video_id}.webm")
        if not (VIDEO / f"{video_id}.jpg").exists():
            print("warning: no poster beat", file=sys.stderr)
        write_tracks(video_id, timeline)
        print(f"{video_id}: {length:.1f} s, {len(beats)} captions, {len(frames)} frames")
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return 0
