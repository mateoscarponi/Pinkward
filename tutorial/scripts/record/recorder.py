"""Record one tutorial video from a script of beats.

A beat is one caption (in English and Spanish) and the actions that go with it: open a page,
move the visible cursor to an element and highlight it, click, type, scroll, wait. The recorder
plays the beats in a 1920x1080 browser with Playwright's video recording, measures when each beat
starts and ends, and writes, next to the video:

* ``content/captions/<id>.<lang>.vtt``: the captions, written by hand in the script, timed by the
  recording itself so they always match;
* ``content/captions/<id>.chapters.<lang>.vtt``: one chapter per beat that names one;
* ``content/captions/<id>.<lang>.txt``: the transcript to download;
* ``media/video/<id>.webm`` and the poster ``media/video/<id>.jpg``.

The pages never show anything personal: the browser has no profile, and the recorded window is the
page only (no address bar or tabs). Breakwater must be a throwaway copy (``preview_server.py``).
"""

from __future__ import annotations

import contextlib
import shutil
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
    addEventListener('mousemove', e => { c.style.left = e.clientX + 'px'; c.style.top = e.clientY + 'px'; }, true);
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

    def move(self, selector: str, *, click=False, highlight=True):
        target = self.page.locator(selector).first
        target.scroll_into_view_if_needed(timeout=8000)
        box = target.bounding_box()
        if not box:
            return
        if highlight:
            self.page.evaluate(
                """([x, y, w, h]) => { const b = document.getElementById('bw-box'); if (!b) return;
                Object.assign(b.style, {left: (x-8)+'px', top: (y-8)+'px', width: (w+16)+'px',
                height: (h+16)+'px', opacity: '1'}); }""",
                [box["x"], box["y"], box["width"], box["height"]],
            )
        tx, ty = box["x"] + min(box["width"] / 2, 120), box["y"] + min(box["height"] / 2, 24)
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
                "() => { const b = document.getElementById('bw-box'); if (b) b.style.opacity = '0'; }"
            )

    def run(self, verb, arg):
        page = self.page
        if verb == "goto":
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
        (CAPTIONS / f"{video_id}.{lang}.vtt").write_text("\n".join(cues), encoding="utf-8")
        (CAPTIONS / f"{video_id}.chapters.{lang}.vtt").write_text(
            "\n".join(chapters), encoding="utf-8"
        )
        (CAPTIONS / f"{video_id}.{lang}.txt").write_text("\n\n".join(text) + "\n", encoding="utf-8")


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
                viewport=SIZE,
                record_video_dir=str(workdir),
                record_video_size=SIZE,
                color_scheme="light",
                reduced_motion="no-preference",
            )
            context.add_init_script(OVERLAY)
            page = context.new_page()
            origin = time.monotonic()  # the video starts with the page
            player = Player(page, args.base_url)
            page.goto(args.base_url + "/orgs/")
            page.wait_for_timeout(600)
            timeline = []
            for beat in beats:
                start = time.monotonic() - origin
                for verb, arg in beat.actions:
                    player.run(verb, arg)
                page.wait_for_timeout(int(beat.hold * 1000))
                if beat.poster:
                    page.screenshot(path=str(VIDEO / f"{video_id}.jpg"), type="jpeg", quality=80)
                timeline.append((beat, start, time.monotonic() - origin))
            player.clear()
            page.wait_for_timeout(500)
            video = page.video
            context.close()
            browser.close()
            shutil.move(video.path(), VIDEO / f"{video_id}.webm")
        if not (VIDEO / f"{video_id}.jpg").exists():
            print("warning: no poster beat", file=sys.stderr)
        write_tracks(video_id, timeline)
        print(f"{video_id}: {timeline[-1][2]:.1f} s, {len(beats)} captions")
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return 0
