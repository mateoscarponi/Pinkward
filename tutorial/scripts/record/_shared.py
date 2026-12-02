"""Helpers shared by the per-video scripts: find pages by what they show, off camera."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import ORG, WATER, act_as, finding_url, scope_url  # noqa: F401
from recorder import Beat, record  # noqa: F401

URLS: dict[str, str] = {}


def remember(name: str, finder):
    """A setup step that stores a URL found off camera, and an action that opens it."""

    def setup(page, base):
        URLS[name] = finder(page, base)

    def visit(page, base):
        page.goto(URLS[name])
        page.wait_for_load_state("networkidle")

    return setup, ("call", visit)


def chain(*steps):
    def run(page, base):
        for step in steps:
            step(page, base)

    return run
