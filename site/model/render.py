"""Draw the model of the first screen again: python model/render.py [--quick] [view ...]

Needs Playwright with Chrome and a graphics card. Run it after changing scene.glsl.js or views.js.
"""

import argparse
import base64
import functools
import http.server
import io
import threading
from pathlib import Path

from PIL import Image, ImageChops, ImageOps
from playwright.sync_api import Error, sync_playwright

HERE = Path(__file__).resolve().parent
OUT = HERE.parent / "src" / "ground"
GPU = ["--enable-gpu", "--ignore-gpu-blocklist", "--disable-gpu-watchdog"]
GPU += ["--disable-domain-blocking-for-3d-apis"]
WIDTH = {"wide": 2400, "small": 1080, "company": 1680}


class Quiet(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".js": "text/javascript",
    }

    def log_message(self, *args):
        pass


def rest(image):
    """The shadow on the page fades out before the picture ends, so no edge shows."""
    alpha = image.getchannel("A").point(lambda a: max(0, round((a - 14) * 255 / 241)))
    w, h = image.size
    side = Image.linear_gradient("L").rotate(90).resize((w // 16, h))
    top = Image.linear_gradient("L").resize((w, h // 24))
    fade = Image.new("L", (w, h), 255)
    fade.paste(side, (0, 0))
    fade.paste(ImageOps.mirror(side), (w - side.width, 0))
    fade.paste(ImageChops.multiply(top, fade.crop((0, 0, w, top.height))), (0, 0))
    # Only the shadow is this clear; the model itself stays as it is.
    solid = alpha.point(lambda a: 255 if a > 165 else 0)
    image.putalpha(Image.composite(alpha, ImageChops.multiply(alpha, fade), solid))
    return image


def draw(p, address, backend, call, values):
    """One picture in a browser of its own. The card may stop halfway: then it starts again."""
    for left in (2, 1, 0):
        browser = p.chromium.launch(channel="chrome", args=[f"--use-angle={backend}", *GPU])
        try:
            page = browser.new_page()
            page.set_default_timeout(0)
            page.on("console", lambda m: "passes" in m.text and print(m.text, flush=True))
            page.goto(address)
            page.wait_for_function("window.isReady || window.failed", timeout=90000)
            return base64.b64decode(page.evaluate(f"a => {call}(...a)", values).split(",")[1])
        except Error as problem:
            if not left:
                raise
            print("again:", str(problem).splitlines()[0], flush=True)
        finally:
            browser.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("views", nargs="*", default=[])
    parser.add_argument("--quick", action="store_true", help="a small, grainy draft")
    parser.add_argument("--modes", default="day,sky,night,data")
    parser.add_argument("--passes", type=int, default=500)
    parser.add_argument(
        "--backend", default="vulkan", help="vulkan compiles this in no time; the others can crash"
    )
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0), functools.partial(Quiet, directory=HERE.parent)
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    address = f"http://127.0.0.1:{server.server_port}/model/"
    with sync_playwright() as p:
        for view in args.views or [*WIDTH, "ward"]:
            modes = {"ward": ["ward"], "company": ["day"]}.get(view, args.modes.split(","))
            for mode in modes:
                if view == "ward":
                    call, values = "drawWard", [384, 64 if args.quick else 1500]
                else:
                    call, values = (
                        "draw",
                        [
                            view,
                            mode,
                            WIDTH[view] // (2 if args.quick else 1),
                            48 if args.quick else args.passes,
                        ],
                    )
                image = Image.open(io.BytesIO(draw(p, address, args.backend, call, values)))
                target = args.out / ("ward.webp" if view == "ward" else f"{view}-{mode}.webp")
                if mode not in ("data", "ward"):
                    image = rest(image)
                if mode == "data":
                    image.convert("RGB").save(target, lossless=True, quality=100, method=6)
                else:
                    image.save(
                        target, quality=90 if view == "ward" else 72, method=6, alpha_quality=92
                    )
                print(target.name, image.size, f"{target.stat().st_size // 1024} KB", flush=True)
    server.shutdown()


if __name__ == "__main__":
    main()
