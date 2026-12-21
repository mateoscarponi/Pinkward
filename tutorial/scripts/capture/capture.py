"""Take the screenshots the tutorial's spotlights and hotspots are drawn on.

Each shot opens a page of the training organization, optionally does something first, scrolls a
section to the top and saves a 1440x900 JPEG (taller where a shot says so) to
``tutorial/media/captures/``. The position of each marked region is written to ``manifest.json``
as percentages of the image, so the spotlights follow the real layout every time the screenshots
are taken again.

Run against a throwaway Pinkward with a fresh database (see ``../preview_server.py``). Two shots
start a test and a retest: start that server with ``--any-hour``, or run them between 08:00 and
18:00 UTC.

    python tutorial/scripts/capture/capture.py --channel chrome
    python tutorial/scripts/capture/capture.py --channel chrome --only test-run retest-fixed

Nothing here contacts a real system: the training organization answers from recordings, the
takedown contacts are made-up registry answers, and tests only touch documentation addresses.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import ORG, VIEWPORT, WATER, act_as, arguments, finding_url, launch, scope_url

OUT = Path(__file__).resolve().parents[2] / "media" / "captures"
CHAIN = "a.node[data-key^='c-lapsed-vendor-access-on-remote-or-industrial-host']"


@dataclass
class Shot:
    name: str
    url: object  # str path, or callable(page, base) -> absolute URL
    marks: dict[str, str] = field(default_factory=dict)
    scroll: str = ""
    before: object = None  # callable(page, base)
    after_load: object = None  # callable(page) run on the final page before the screenshot
    height: int = 0  # a taller screenshot than the viewport, for long menus


def _vpn(page, base):
    return finding_url(page, base, "VPN or remote-access gateway")


def _redis(page, base):
    return finding_url(page, base, "Redis or Valkey key-value store")


def _office_rules(page, base):
    return scope_url(page, base, "192.0.2.0/24", "testing")


def _link(path: str, text: str):
    """The URL of the first link on ``path`` whose text holds ``text`` (ids differ per database)."""

    def find(page, base):
        page.goto(base + path)
        href = page.locator("main a", has_text=text).first.get_attribute("href")
        return base + href

    return find


def _after(heading: str) -> str:
    """The first table under a section heading, whatever tables the page shows before it."""
    return f".panel-head:has-text('{heading}') ~ .table-wrap >> nth=0"


def _open_details(page):
    for summary in page.locator("details.explain summary").all():
        summary.click()


def _open_first_details(page):
    page.locator("details.explain summary").first.click()


def _open_menu(page):
    """Open every group of the menu at once; in the app, opening one closes the others."""
    page.locator("nav.sidebar").evaluate(
        "menu => menu.querySelectorAll('details').forEach(d => { d.removeAttribute('name'); d.open = true; })"
    )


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


def _chain_node(page, base):
    """The attack path map with the chain "a lapsed vendor access" of the VPN gateway chosen."""
    page.goto(f"{base}{ORG}/attack-paths/")
    node = page.locator(CHAIN).first
    return f"{base}{ORG}/attack-paths/?node={node.get_attribute('data-key')}"


def _draft(page, base):
    page.goto(f"{base}{ORG}/assistant/")
    row = page.locator("tbody tr").filter(has_text="Remote screen access").first
    return base + row.locator("a").first.get_attribute("href")


def _portfolio(page, base):
    act_as(page, "Consultant")
    return f"{base}/portfolio/"


def _back_to_admin(page):
    act_as(page, "Local admin")


def _draft_notice(page, base):
    page.goto(f"{base}{ORG}/notices/new")
    page.locator("label", has_text="Remote Desktop (RDP) on 192.0.2.30").locator(
        "input"
    ).first.check()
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
    act_as(page, "Local admin")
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
        page.fill("#id_expires_on", (date.today() + timedelta(days=45)).isoformat())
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


def _takedown(page, base):
    act_as(page, "Local admin")
    url = _link(ORG + "/lookalikes/", "examp1e")(page, base)
    return url.rstrip("/") + "/takedown"


SHOTS = [
    # Start
    Shot(
        "organizations",
        "/orgs/",
        {
            "tile": "a.tile >> nth=1",
            "tour": ".tour-card",
            "tutorial": "a.tutorial-link",
            "header": "header.topbar",
        },
    ),
    Shot(
        "home",
        ORG + "/",
        {
            "sidebar": "nav.sidebar",
            "switcher": "details.switcher",
            "actas": "li.local-switches",
            "tutorial": "a.tutorial-link",
            "tour": ".tour-card",
            "tiles": "ul.cards",
            "score": "ul.cards li >> nth=2",
            "actions": "header.page-head .actions",
            "fixfirst": ".table-wrap >> nth=0",
        },
    ),
    Shot(
        "home-changes",
        ORG + "/",
        {"changes": "ul.changes", "testing": ".grid-2 section >> nth=0"},
        scroll="#changes-title",
    ),
    Shot(
        "menu",
        ORG + "/",
        {
            "exposed": "nav.sidebar .nav-group >> nth=1",
            "names": "nav.sidebar .nav-group >> nth=2",
            "checks": "nav.sidebar .nav-group >> nth=3",
            "fix": "nav.sidebar .nav-group >> nth=4",
            "prove": "nav.sidebar .nav-group >> nth=5",
        },
        after_load=_open_menu,
        height=1700,
    ),
    Shot(
        "signin",
        ORG + "/sign-in/",
        {"rule": "section.card:has(#change-title)", "people": ".table-wrap >> nth=0"},
    ),
    Shot(
        "passes",
        ORG + "/passes/",
        {"warn": "main p.message >> nth=0", "list": ".table-wrap >> nth=0"},
    ),
    Shot("water-onboarding", WATER + "/", {"checklist": "ol.checklist", "tiles": "ul.cards"}),
    # What is exposed
    Shot("scopes", ORG + "/scopes/", {"table": ".table-wrap", "add": "form.card"}),
    Shot(
        "scope-dns",
        lambda page, base: scope_url(page, base, "example.com"),
        {"record": "section.card >> nth=0", "check": "text=Check now", "start": "form.narrow"},
        before=_dns_challenge,
    ),
    Shot(
        "networks",
        ORG + "/networks/",
        {
            "search": "header .actions",
            "explain": "details.explain",
            "table": ".table-wrap >> nth=0",
            "maybe": "tbody tr:has-text('May be yours')",
        },
    ),
    Shot(
        "network-candidate",
        _link(ORG + "/networks/", "2001:db8:5a17"),
        {
            "add": "header .actions",
            "records": "section.card >> nth=0",
            "yours": "section.card >> nth=1",
            "why": "section.card >> nth=2",
        },
    ),
    Shot(
        "rules-sweep",
        _office_rules,
        {
            "sweep": "section.card:has-text('Check of the whole network')",
            "button": "button:has-text('Check the whole network')",
            "force": "section.card:has-text('In force')",
        },
        scroll="section.card:has-text('In force')",
    ),
    Shot(
        "surface",
        ORG + "/inventory/surface/",
        {"discover": "header .actions", "confirmed": ".table-wrap >> nth=0"},
    ),
    Shot(
        "surface-candidates",
        ORG + "/inventory/surface/",
        {"candidates": _after("To verify"), "runs": _after("Latest searches")},
        scroll=".panel-head:has-text('To verify')",
    ),
    Shot(
        "changes",
        ORG + "/changes/",
        {"run": "header .actions", "period": "nav.segmented", "list": "ul.changes"},
    ),
    Shot(
        "lookalikes",
        ORG + "/lookalikes/",
        {
            "check": "header .actions",
            "explain": "details.explain",
            "tabs": "nav.segmented",
            "table": ".table-wrap >> nth=0",
        },
    ),
    Shot(
        "lookalike-detail",
        _link(ORG + "/lookalikes/", "examp1e"),
        {
            "takedown": "header .actions",
            "imitates": "section.card >> nth=0",
            "has": "section.card >> nth=1",
            "ours": "section.card:has-text('Is it yours?')",
            "harmless": "section.card:has-text('Is it harmless?')",
        },
    ),
    Shot(
        "cloud",
        ORG + "/cloud/",
        {
            "explain": "details.explain",
            "accounts": ".table-wrap >> nth=0",
            "reads": "ul.check-list",
        },
    ),
    Shot(
        "cloud-account",
        _link(ORG + "/cloud/", "Production"),
        {"check": "header .actions", "tiles": "ul.cards", "problems": ".table-wrap >> nth=0"},
    ),
    Shot(
        "vendors",
        ORG + "/vendors/",
        {"add": "header .actions", "tiles": "ul.cards", "attention": ".table-wrap >> nth=0"},
    ),
    Shot(
        "vendor-access",
        _link(ORG + "/vendors/", "Harborlight IT Services"),
        {
            "review": "header .actions",
            "facts": ".detail-grid .card >> nth=0",
            "reaches": ".table-wrap >> nth=0",
            "problems": ".table-wrap >> nth=1",
        },
    ),
    Shot("services", ORG + "/inventory/assets/", {"table": ".table-wrap"}),
    Shot(
        "service-redis",
        _redis_asset,
        {"seen": ".table-wrap >> nth=1", "context": "form.card"},
        scroll="text=What the internet saw",
    ),
    Shot(
        "upload",
        ORG + "/inventory/imports/",
        {
            "upload": "form.card",
            "itself": "section.card:has-text('What the internet sees')",
            "recent": ".table-wrap >> nth=0",
        },
        height=1500,
    ),
    Shot(
        "routes",
        ORG + "/networks/",
        {"routes": _after("Who may announce your networks")},
        scroll=".panel-head:has-text('Who may announce')",
    ),
    Shot(
        "ai-answers",
        ORG + "/ai-answers/",
        {"wrong": "section[aria-labelledby='wrong-title']", "ask": "section.card:has(#ask-title)"},
    ),
    Shot(
        "web-pages",
        ORG + "/web-pages/",
        {"tiles": "ul.cards", "page": "section.watched-page >> nth=0"},
    ),
    Shot(
        "chatbots",
        ORG + "/web-pages/chatbots/",
        {"list": ".table-wrap >> nth=0"},
    ),
    Shot(
        "package-names",
        ORG + "/package-names/",
        {"first": "section[aria-labelledby^='group-'] >> nth=0"},
    ),
    Shot(
        "keys-in-code",
        ORG + "/keys-in-code/",
        {"tiles": "ul.cards", "key": "section[aria-labelledby^='kind-'] >> nth=0"},
    ),
    Shot(
        "leaks",
        ORG + "/leaked-passwords/",
        {"tiles": "ul.cards", "list": ".table-wrap >> nth=0"},
    ),
    # Safety checks
    Shot(
        "posture",
        ORG + "/posture/",
        {"tiles": "ul.cards", "table": ".table-wrap >> nth=0", "run": "header .actions"},
    ),
    Shot(
        "certificates",
        ORG + "/posture/certificates",
        {"tiles": "ul.cards", "shorter": _after("less and less"), "list": _after("Your cert")},
    ),
    Shot(
        "mail",
        ORG + "/mail/",
        {
            "explain": "details.explain",
            "domains": ".table-wrap >> nth=0",
            "upload": "form.form-card",
            "mailbox": "div.card:has-text('Your operator can connect')",
        },
    ),
    Shot(
        "mail-domain",
        _link(ORG + "/mail/", "example.com"),
        {"tiles": "ul.cards", "path": "ol.steps", "record": "section.card >> nth=1"},
    ),
    Shot(
        "mail-senders",
        _link(ORG + "/mail/", "example.com"),
        {"failing": ".table-wrap >> nth=0", "unknown": ".table-wrap >> nth=1"},
        scroll="#senders",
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
        {"limits": "h2:has-text('5. Limits') + ul", "title": "h2:has-text('5. Limits')"},
        scroll="h2:has-text('4. Rules agreed')",
    ),
    Shot(
        "gate",
        ORG + "/gate/",
        {"answer": ".table-wrap >> nth=0", "never": "form.narrow-form >> nth=0"},
        height=1100,
    ),
    Shot("call-back", ORG + "/call-back/", {"rule": "main section >> nth=0"}, height=1100),
    Shot(
        "call-back-drill",
        ORG + "/call-back/",
        {
            "start": "section[aria-labelledby='practise'] form.card",
            "showed": "section[aria-labelledby='results']",
        },
        scroll="#practise",
        height=1300,
    ),
    Shot("drills", ORG + "/drills/", {"tiles": "ul.cards", "launch": ".table-wrap >> nth=0"}),
    # Fix it
    Shot(
        "findings",
        ORG + "/findings/",
        {"filters": "nav.filter-bar", "table": ".table-wrap", "deadline": "td.nowrap >> nth=0"},
    ),
    Shot(
        "finding-vpn",
        _vpn,
        {
            "head": "header.page-head",
            "actions": "header .actions",
            "plan": "section.card:has(#playbook-title)",
        },
    ),
    Shot(
        "finding-vpn-why",
        _vpn,
        {"breakdown": "table.breakdown", "chain": "ul.chains"},
        scroll="text=Why it has this urgency",
    ),
    Shot(
        "finding-vpn-aside",
        _vpn,
        {
            "status": "aside form.card",
            "deadline": "aside section.card:has-text('Deadline')",
            "tickets": "#tickets",
        },
        scroll="aside",
    ),
    Shot("finding-redis-chain", _redis, {"chain": "ul.chains"}, scroll="ul.chains"),
    Shot(
        "finding-explain",
        _redis,
        {"assistant": "#assistant", "explain": "#assistant button"},
        scroll="#assistant",
    ),
    Shot(
        "targets",
        ORG + "/findings/targets",
        {"form": "form.card", "rules": ".grid-2 section >> nth=1"},
    ),
    Shot(
        "attack-paths",
        ORG + "/attack-paths/",
        {
            "explain": "details.explain",
            "filters": "form.paths-filters",
            "map": ".paths-frame",
        },
    ),
    Shot(
        "attack-node",
        _chain_node,
        {
            "chain": CHAIN,
            "host": "a.node[aria-label*='Host 192.0.2.10']",
            "map": ".paths-frame",
        },
        scroll="form.paths-filters",
    ),
    Shot(
        "attack-details",
        _chain_node,
        {"details": "#details"},
        scroll="#details",
    ),
    Shot(
        "assistant",
        ORG + "/assistant/",
        {
            "explain": "details.explain",
            "settings": "form.form-card",
        },
    ),
    Shot(
        "assistant-drafts",
        ORG + "/assistant/",
        {"providers": "form.form-card", "drafts": ".table-wrap >> nth=0"},
        scroll="form.form-card",
    ),
    Shot(
        "assistant-draft",
        _draft,
        {
            "answer": ".assistant-answer",
            "review": "section.card:has-text('Mark as reviewed')",
            "checks": "section.card:has-text('Checks')",
        },
    ),
    Shot(
        "doors",
        ORG + "/attack-paths/doors",
        {"tiles": "ul.cards", "first": "section[aria-labelledby^='door-'] >> nth=0"},
    ),
    Shot(
        "reports-from-outside",
        ORG + "/reports-from-outside/",
        {"write": "header .actions", "list": ".table-wrap >> nth=0"},
    ),
    Shot("notice-new", ORG + "/notices/new", {"form": "form.card"}),
    Shot("detection", ORG + "/detection/", {"download": "header .actions", "table": ".table-wrap"}),
    Shot(
        "tripwires",
        ORG + "/decoys/tripwires/",
        {"list": ".table-wrap >> nth=0", "make": "form.form-card"},
        height=1100,
    ),
    Shot("decoys", ORG + "/decoys/", {"intro": "header.page-head"}),
    # Prove it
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
    Shot(
        "report-standards",
        ORG + "/reports/",
        {
            "warning": "#compliance-title ~ p.message",
            "legend": "#compliance-title ~ p.help >> nth=0",
            "first": "h3[id^='framework-'] >> nth=0",
        },
        scroll="#compliance-title",
    ),
    Shot("audit", ORG + "/reports/audit", {"status": "main section >> nth=0"}),
    Shot("metrics", ORG + "/metrics/", {"tiles": "ul.cards"}),
    Shot(
        "receipts",
        ORG + "/receipts/",
        {"check": "header .actions", "list": ".table-wrap >> nth=0"},
    ),
    Shot(
        "insurance",
        ORG + "/insurance/",
        {"explain": "header.page-head ~ p.message", "table": ".table-wrap >> nth=0"},
    ),
    Shot(
        "lasting",
        ORG + "/metrics/",
        {"lasting": "section[aria-labelledby='lasting']"},
        scroll="#lasting",
    ),
    # Work with others
    Shot(
        "programs",
        ORG + "/programs/",
        {
            "explain": "details.explain",
            "joined": _after("Programs you take part in"),
            "counts": _after("Your counts today"),
        },
        height=1100,
    ),
    Shot(
        "consultants",
        ORG + "/consultants/",
        {
            "explain": "details.explain",
            "who": ".table-wrap >> nth=0",
            "form": "form.form-card",
        },
    ),
    Shot(
        "consultants-form",
        ORG + "/consultants/",
        {"form": "form.form-card"},
        scroll="form.form-card",
    ),
    Shot(
        "tickets",
        ORG + "/tickets/",
        {
            "explain": "details.explain",
            "integrations": ".table-wrap >> nth=0",
            "add": "form.form-card",
        },
    ),
    Shot(
        "ticket-detail",
        _link(ORG + "/tickets/", "Infrastructure issues"),
        {"actions": "header .actions", "tiles": "ul.cards", "issues": ".table-wrap >> nth=0"},
    ),
    Shot(
        "ticket-pretend",
        _link(ORG + "/tickets/", "Infrastructure issues"),
        {"pretend": "form.form-card >> nth=0"},
        scroll="text=Pretend you work in GitHub",
    ),
    Shot(
        "portfolio",
        _portfolio,
        {
            "banner": "header.page-head",
            "warning": "main .message-warning >> nth=0",
            "sort": "nav.segmented",
            "table": ".table-wrap",
        },
    ),
    # The shots below change the throwaway database; they come last.
    Shot(
        "takedown",
        _takedown,
        {"contacts": ".table-wrap", "message": "main p.message", "use": "text=Use >> nth=0"},
    ),
    Shot(
        "notice-approve",
        _notice,
        {"actions": "header .actions", "timeline": "aside"},
    ),
    Shot(
        "acceptance-pending",
        _accept_request,
        {"acceptance": "aside section.card:has-text('Risk acceptance')"},
        scroll="aside section.card:has-text('Risk acceptance')",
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
    width, height = page.viewport_size["width"], page.viewport_size["height"]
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
    if not args.only:  # a full run forgets the shots that no longer exist
        manifest = {
            name: value for name, value in manifest.items() if name in {s.name for s in SHOTS}
        }
    with sync_playwright() as playwright:
        browser = launch(playwright, args)
        context = browser.new_context(viewport=VIEWPORT, color_scheme="light")
        page = context.new_page()
        for shot in SHOTS:
            if args.only and shot.name not in args.only:
                continue
            size = dict(VIEWPORT, height=shot.height or VIEWPORT["height"])
            page.set_viewport_size(size)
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
                "width": size["width"],
                "height": size["height"],
                "marks": {key: value for key, value in marks.items() if value},
            }
            if shot.name == "portfolio":
                _back_to_admin(page)
            missing = [key for key, value in marks.items() if not value]
            print(
                f"{shot.name}: {len(marks) - len(missing)} marks"
                + (f", missing {missing}" if missing else "")
            )
            # Written after every shot, so a failure later keeps the shots already taken.
            manifest_path.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
        browser.close()
    manifest_path.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
