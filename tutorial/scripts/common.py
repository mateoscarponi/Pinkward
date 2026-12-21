"""Shared helpers for the capture and recording scripts.

They drive a throwaway Pinkward (``preview_server.py``, port 8767 by default) with the training
organization Saltmarsh Logistics. They never use the actions that would contact a real domain:
"Prepare a notice", "Check now" on a proof, rules of engagement for ``example.com`` or a level 3
simulation. Tests and retests only touch documentation addresses, which never answer.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path

TUTORIAL = Path(__file__).resolve().parents[1]
MEDIA = TUTORIAL / "media"
ORG = "/orgs/saltmarsh-logistics-training"
WATER = "/orgs/riverside-water-utility-training"
VIEWPORT = {"width": 1440, "height": 900}


def arguments(description: str) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(
        "--base-url", default=os.environ.get("PINKWARD_URL", "http://127.0.0.1:8767")
    )
    parser.add_argument(
        "--channel",
        default=os.environ.get("PLAYWRIGHT_CHANNEL", ""),
        help="installed browser to use (chrome or msedge); default: Playwright's Chromium",
    )
    parser.add_argument("--only", nargs="*", default=[], help="names to run (default: all)")
    return parser.parse_args()


def launch(playwright, args):
    options = {"headless": True}
    if args.channel:
        options["channel"] = args.channel
    return playwright.chromium.launch(**options)


def finding_url(page, base: str, title: str, endpoint: str = "") -> str:
    """The URL of an open or resolved finding, found by its title (ids differ per database)."""
    for status in ("active", "resolved", "accepted", "pending"):
        page.goto(f"{base}{ORG}/findings/?status={status}")
        rows = page.locator("tbody tr").filter(has_text=title)
        if endpoint:
            rows = rows.filter(has_text=endpoint)
        if rows.count():
            return base + rows.first.locator("a.row-link").get_attribute("href")
    raise LookupError(f"No finding {title!r} {endpoint!r}")


def scope_url(page, base: str, value: str, section: str = "scopes") -> str:
    page.goto(f"{base}{ORG}/scopes/")
    href = page.locator("a.row-link", has_text=value).first.get_attribute("href")
    scope_id = href.rstrip("/").split("/")[-1]
    if section == "testing":
        return f"{base}{ORG}/testing/scopes/{scope_id}/"
    return base + href


def act_as(page, name: str) -> None:
    """Switch the local session to "Local admin", "Second admin" or "Consultant".

    The header shows one button for each person the session is not; none for the current one.
    Switching to the consultant lands on the portfolio.
    """
    button = page.locator(f'form.local-switch button[title="Act as {name}"]')
    if button.count():
        button.first.click()
        page.wait_for_load_state()
