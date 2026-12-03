"""Take the screenshots the tutorial's spotlights and hotspots are drawn on.

Each shot opens a page of the training organization, optionally does something first, scrolls a
section to the top and saves a 1440x900 JPEG to ``tutorial/media/captures/``. The position of each
marked region is written to ``manifest.json`` as percentages of the image, so the spotlights follow
the real layout every time the screenshots are taken again.

Run against a throwaway Breakwater with a fresh database (see ``../preview_server.py``) during the
training testing window (08:00-18:00 UTC), because two shots start a test and a retest:

    python tutorial/scripts/capture/capture.py --channel chrome
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import ORG, VIEWPORT, WATER, act_as, arguments, finding_url, launch, scope_url

OUT = Path(__file__).resolve().parents[2] / "media" / "captures"


@dataclass
class Shot:
    name: str
    url: object  # str path, or callable(page, base) -> absolute URL
    marks: dict[str, str] = field(default_factory=dict)
    scroll: str = ""
    before: object = None  # callable(page, base)
    after_load: object = None  # callable(page) run on the final page before the screenshot


def _vpn(page, base):
    return finding_url(page, base, "VPN or remote-access gateway")


def _redis(page, base):
    return finding_url(page, base, "Redis or Valkey key-value store")


def _office_rules(page, base):
    return scope_url(page, base, "192.0.2.0/24", "testing")


def _open_details(page):
    for summary in page.locator("details.explain summary").all():
        summary.click()


def _dns_challenge(page, base):
    page.goto(scope_url(page, base, "example.com"))
    if not page.locator("text=Publish a TXT record").count():
        page.select_option("#id_method", "dns_txt")
        page.get_by_role("button", name="Create challenge").click()
        page.wait_for_load_state()


def _start_test(page, base):
    page.goto(_office_rules(page, base))
    page.get_by_role("button", name="Run a test at level 2").click()
    page.wait_for_load_state()
    page.wait_for_timeout(9000)


def _redis_asset(page, base):
    page.goto(f"{base}{ORG}/inventory/assets/")
    return base + page.locator("a.row-link", has_text="6379").first.get_attribute("href")


def _draft_notice(page, base):
    page.goto(f"{base}{ORG}/notices/new")
    page.locator("label", has_text="Remote Desktop (RDP) on").locator("input").check()
    page.fill("#id_recipient_email", "security@example.com")
    page.select_option("#id_contact_source", "manual")
    page.fill("#id_contact_detail", "Training scenario: reserved example address.")
    page.get_by_role("button", name="Create draft").click()
    page.wait_for_load_state()
    page.get_by_role("button", name="Submit for approval").click()
    page.wait_for_load_state()
    act_as(page, "Second admin")
    return page.url


def _notice(page, base):
    page.goto(f"{base}{ORG}/notices/")
    links = page.locator("main a", has_text="EXP-")
    if not links.count():
        return _draft_notice(page, base)
    act_as(page, "Second admin")
    return base + links.first.get_attribute("href")


def _accept_request(page, base):
    act_as(page, "Local admin")
    url = finding_url(page, base, "Mail access without encryption")
    page.goto(url)
    if page.locator("#id_reason").count():
        page.fill(
            "#id_reason",
            "Old mail clients still need POP3 until the move to the new mail service in January.",
        )
        page.fill("#id_expires_on", "2027-01-31")
        page.get_by_role("button", name="Ask to accept the risk").click()
        page.wait_for_load_state()
    act_as(page, "Second admin")
    return url


def _retest(page, base):
    act_as(page, "Local admin")
    url = finding_url(page, base, "Remote Desktop (RDP)")
    page.goto(url)
    button = page.get_by_role("button", name="Retest this finding")
    if button.count():
        button.click()
        page.wait_for_load_state()
    return url


def _level3(page, base):
    act_as(page, "Local admin")
    url = _office_rules(page, base)
    page.goto(url)
    if "waiting for a second administrator" not in page.content():
        page.select_option("#id_level", "3")
        page.check("#id_confirm")
        page.get_by_role("button", name="Sign", exact=True).click()
        page.wait_for_load_state()
    act_as(page, "Second admin")
    return url


SHOTS = [
    Shot("organizations", "/orgs/", {"tile": "a.tile >> nth=1", "header": "header.topbar"}),
    Shot(
        "overview",
        ORG + "/",
        {
            "sidebar": "nav.sidebar",
            "switcher": "details.switcher",
            "actas": "form.local-switch",
            "tiles": "ul.cards",
            "score": "ul.cards li >> nth=2",
            "fixfirst": ".table-wrap >> nth=0",
            "actions": "header.page-head .actions",
        },
    ),
    Shot(
        "overview-changes",
        ORG + "/",
        {"changes": "ul.changes", "testing": ".grid-2 section >> nth=0"},
        scroll="#changes-title",
    ),
    Shot("water-onboarding", WATER + "/", {"checklist": "ol.checklist", "tiles": "ul.cards"}),
    Shot("scopes", ORG + "/scopes/", {"table": ".table-wrap", "add": "form.card"}),
    Shot(
        "scope-dns",
        lambda page, base: scope_url(page, base, "example.com"),
        {"record": "section.card >> nth=0", "check": "text=Check now", "start": "form.narrow"},
        before=_dns_challenge,
    ),
    Shot(
        "surface",
        ORG + "/inventory/surface/",
        {"discover": "header .actions", "confirmed": ".table-wrap >> nth=0"},
    ),
    Shot(
        "surface-candidates",
        ORG + "/inventory/surface/",
        {"candidates": ".table-wrap >> nth=1", "runs": ".table-wrap >> nth=2"},
        scroll="text=To verify",
    ),
    Shot(
        "changes",
        ORG + "/changes/",
        {"run": "header .actions", "period": "nav.segmented", "list": "ul.changes"},
    ),
    Shot(
        "posture",
        ORG + "/posture/",
        {"tiles": "ul.cards", "table": ".table-wrap >> nth=0", "run": "header .actions"},
    ),
    Shot(
        "imports",
        ORG + "/inventory/imports/",
        {"upload": "form.card", "shodan": "section.search-card"},
    ),
    Shot("services", ORG + "/inventory/assets/", {"table": ".table-wrap"}),
    Shot(
        "service-redis",
        _redis_asset,
        {"seen": ".table-wrap >> nth=1", "context": "form.card"},
        scroll="text=What the internet saw",
    ),
    Shot(
        "findings",
        ORG + "/findings/",
        {"filters": "nav.filter-bar", "table": ".table-wrap", "deadline": "td.nowrap >> nth=0"},
    ),
    Shot(
        "finding-vpn",
        _vpn,
        {"head": "header.page-head", "actions": "header .actions", "plan": "ol.steps"},
    ),
    Shot(
        "finding-vpn-why",
        _vpn,
        {
            "position": "p.small-lead",
            "breakdown": "table.breakdown",
            "chain": "ul.chains",
        },
        scroll="text=Why it stands here",
    ),
    Shot(
        "finding-vpn-aside",
        _vpn,
        {
            "status": "aside form.card",
            "deadline": "#deadline-title >> xpath=..",
            "acceptance": "#acceptance-title >> xpath=..",
        },
        scroll="aside",
    ),
    Shot("finding-redis-chain", _redis, {"chain": "ul.chains"}, scroll="text=Exposure chain"),
    Shot(
        "targets",
        ORG + "/findings/targets",
        {"form": "form.card", "rules": ".grid-2 section >> nth=1"},
    ),
    Shot(
        "testing",
        ORG + "/testing/",
        {"stop": "header .actions", "scopes": ".table-wrap >> nth=0", "levels": "details.explain"},
        after_load=_open_details,
    ),
    Shot(
        "rules",
        _office_rules,
        {"meta": "p.meta", "run": "header .actions", "sign": "form.card", "force": "aside .card"},
    ),
    Shot(
        "rules-document",
        lambda page, base: _office_rules(page, base) + "rules",
        {"limits": "text=5. Limits"},
    ),
    Shot("drills", ORG + "/drills/", {"tiles": "ul.cards", "launch": ".table-wrap >> nth=0"}),
    Shot("detection", ORG + "/detection/", {"download": "header .actions", "table": ".table-wrap"}),
    Shot("decoys", ORG + "/decoys/", {"intro": "header.page-head"}),
    Shot(
        "report",
        ORG + "/reports/",
        {"exports": "header .actions", "score": "main section >> nth=0"},
    ),
    Shot(
        "report-frameworks",
        ORG + "/reports/",
        {"csf": ".table-wrap >> nth=2"},
        scroll="text=NIST Cybersecurity Framework 2.0",
    ),
    Shot("audit", ORG + "/reports/audit", {"status": "main section >> nth=0"}),
    Shot("metrics", ORG + "/metrics/", {"tiles": "ul.cards"}),
    Shot("notice-new", ORG + "/notices/new", {"form": "form.card"}),
    # The shots below change the throwaway database; they come last.
    Shot(
        "notice-approve",
        _notice,
        {"actions": "header .actions", "timeline": "aside"},
    ),
    Shot(
        "acceptance-pending",
        _accept_request,
        {"acceptance": "#acceptance-title >> xpath=.."},
        scroll="aside",
    ),
    Shot(
        "level3-approve",
        _level3,
        {"approve": ".message.approve", "meta": "p.meta"},
    ),
    Shot(
        "test-run",
        lambda page, base: page.url,
        {"tiles": "ul.cards", "log": ".table-wrap"},
        before=_start_test,
    ),
    Shot("retest-fixed", _retest, {"banner": ".message-success", "head": "header.page-head"}),
]


def rect(page, selector: str):
    locator = page.locator(selector).first
    if not locator.count():
        return None
    box = locator.bounding_box()
    if not box:
        return None
    width, height = VIEWPORT["width"], VIEWPORT["height"]
    x0, y0 = max(box["x"], 0), max(box["y"], 0)
    x1, y1 = min(box["x"] + box["width"], width), min(box["y"] + box["height"], height)
    if x1 <= x0 or y1 <= y0:
        return None
    return [
        round(100 * x0 / width, 2),
        round(100 * y0 / height, 2),
        round(100 * (x1 - x0) / width, 2),
        round(100 * (y1 - y0) / height, 2),
    ]


def main() -> int:
    from playwright.sync_api import sync_playwright

    args = arguments(__doc__.splitlines()[0])
    OUT.mkdir(parents=True, exist_ok=True)
    manifest_path = OUT / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    with sync_playwright() as playwright:
        browser = launch(playwright, args)
        context = browser.new_context(viewport=VIEWPORT, color_scheme="light")
        page = context.new_page()
        for shot in SHOTS:
            if args.only and shot.name not in args.only:
                continue
            if shot.before:
                shot.before(page, args.base_url)
            url = shot.url(page, args.base_url) if callable(shot.url) else args.base_url + shot.url
            if page.url != url:
                page.goto(url)
            page.wait_for_load_state("networkidle")
            if shot.after_load:
                shot.after_load(page)
            if shot.scroll:
                page.locator(shot.scroll).first.evaluate(
                    "el => window.scrollTo(0, el.getBoundingClientRect().top + window.scrollY - 72)"
                )
            else:
                page.evaluate("window.scrollTo(0, 0)")
            page.wait_for_timeout(250)
            page.screenshot(path=str(OUT / f"{shot.name}.jpg"), type="jpeg", quality=82)
            marks = {key: rect(page, selector) for key, selector in shot.marks.items()}
            manifest[shot.name] = {
                "width": VIEWPORT["width"],
                "height": VIEWPORT["height"],
                "marks": {key: value for key, value in marks.items() if value},
            }
            missing = [key for key, value in marks.items() if not value]
            print(
                f"{shot.name}: {len(marks) - len(missing)} marks"
                + (f", missing {missing}" if missing else "")
            )
        browser.close()
    manifest_path.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
