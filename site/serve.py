"""Show the built site on this computer: http://127.0.0.1:8770/ by default.

Serves ``site/dist`` with the tutorial under ``/tutorial/``, as the published pages do. It reuses
the tutorial's own server: the same strict headers, and only on a loopback address.

    cd site && npm ci && npm run build && python serve.py            # or: python serve.py 8770
"""

from __future__ import annotations

import http.server
import importlib.util
import sys
from functools import partial
from pathlib import Path

DIST = Path(__file__).resolve().parent / "dist"
TUTORIAL = Path(__file__).resolve().parent.parent / "tutorial"

spec = importlib.util.spec_from_file_location("pinkward_site_tutorial", TUTORIAL / "serve.py")
tutorial = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tutorial)


class Handler(tutorial.Handler):
    def send_head(self):
        if self.path.startswith("/tutorial/"):
            self.path = self.path.removeprefix("/tutorial")
            self.directory = str(TUTORIAL)
        else:
            self.directory = str(DIST)
        return super().send_head()

    def send_error(self, code, message=None, explain=None):
        page = DIST / "404.html"
        if code != 404 or not page.is_file():
            return super().send_error(code, message, explain)
        body = page.read_bytes()
        self.send_response(404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        return None

    def log_message(self, *args):
        """Quiet: it usually runs next to the app."""


if __name__ == "__main__":
    if not (DIST / "index.html").is_file():
        raise SystemExit("Build the site first: cd site, npm ci, npm run build")
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8770
    print(f"The Pinkward site is on http://127.0.0.1:{port}/ (Ctrl+C to stop)", flush=True)
    handler = partial(Handler, directory=str(DIST))
    # The browser asks for many files at once; the default queue of 5 refuses some of them.
    http.server.ThreadingHTTPServer.request_queue_size = 128
    http.server.ThreadingHTTPServer(("127.0.0.1", port), handler).serve_forever()
