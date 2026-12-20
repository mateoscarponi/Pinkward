"""The landing page in site/: strict CSP, no third parties, working links, budget, contrast."""

import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

SITE = Path(__file__).resolve().parent.parent / "site"
INDEX = SITE / "index.html"


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags: list[tuple[str, dict]] = []
        self.ids: set[str] = set()
        self.inline_script = False
        self.inline_style = False
        self._in = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.tags.append((tag, attrs))
        if "id" in attrs:
            self.ids.add(attrs["id"])
        self._in = tag

    def handle_data(self, data):
        if self._in == "script" and data.strip():
            self.inline_script = True
        if self._in == "style" and data.strip():
            self.inline_style = True

    def handle_endtag(self, tag):
        self._in = None


@pytest.fixture(scope="module")
def page():
    parser = Page()
    parser.feed(INDEX.read_text(encoding="utf-8"))
    return parser


def test_content_security_policy_is_strict(page):
    metas = [
        a for t, a in page.tags if t == "meta" and a.get("http-equiv") == "Content-Security-Policy"
    ]
    assert len(metas) == 1
    policy = {
        part.split()[0]: part.split()[1:] for part in metas[0]["content"].split(";") if part.strip()
    }
    assert policy["default-src"] == ["'none'"]
    for directive in ("script-src", "style-src", "img-src", "font-src"):
        assert policy[directive] == ["'self'"], directive
    assert policy["connect-src"] == ["'none'"]
    assert "'unsafe-inline'" not in metas[0]["content"]
    assert "'unsafe-eval'" not in metas[0]["content"]


def test_no_inline_code_or_styles(page):
    assert not page.inline_script
    assert not page.inline_style
    assert not any(t == "style" for t, _ in page.tags)
    for tag, attrs in page.tags:
        assert "style" not in attrs, tag
        assert not any(name.startswith("on") for name in attrs), tag
        if tag == "script":
            assert attrs.get("src"), "scripts must be files"


def test_no_third_party_resources(page):
    for tag, attrs in page.tags:
        for name in ("src", "href"):
            value = attrs.get(name, "")
            if tag == "a":
                continue
            assert not re.match(r"^(https?:)?//", value), (tag, value)


def test_local_links_and_anchors_resolve(page):
    for _tag, attrs in page.tags:
        for name in ("src", "href"):
            value = attrs.get(name)
            if not value or re.match(r"^(https?:|mailto:)", value):
                continue
            if value.startswith("#"):
                assert value == "#" or value[1:] in page.ids, value
            elif "data-tutorial-link" in attrs:
                # The Pages workflow publishes the tutorial next to the page; here it is one up.
                assert value == "tutorial/", value
                assert (SITE.parent / "tutorial" / "index.html").is_file(), value
            else:
                assert (SITE / value.split("#")[0]).is_file(), value
        for name in ("aria-controls", "aria-labelledby", "aria-describedby"):
            for ref in attrs.get(name, "").split():
                assert ref in page.ids, (name, ref)


def test_external_links_are_https_and_isolated(page):
    for tag, attrs in page.tags:
        href = attrs.get("href", "")
        if tag == "a" and href.startswith("http"):
            assert href.startswith("https://"), href
            assert {"noopener", "noreferrer"} <= set(attrs.get("rel", "").split()), href


def test_script_budget_and_structure():
    scripts = list(SITE.rglob("*.js"))
    assert sum(path.stat().st_size for path in scripts) < 200 * 1024
    text = INDEX.read_text(encoding="utf-8")
    assert '<html lang="en">' in text
    assert text.count("<h1") == 1
    for section in ("how", "demo", "safe", "drills", "start"):
        assert f'id="{section}"' in text


def test_only_documentation_addresses_appear():
    text = INDEX.read_text(encoding="utf-8") + (SITE / "js" / "site.js").read_text("utf-8")
    for ip in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", text):
        assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")), ip


def _variables(css: str, block: str) -> dict[str, str]:
    return dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})", block))


def _luminance(hex_color: str) -> float:
    channels = [int(hex_color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast(a: str, b: str) -> float:
    high, low = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def test_text_colours_meet_wcag_aa():
    """The page uses the light Ledger palette: every text colour on every surface it sits on."""
    css = (SITE / "css" / "site.css").read_text(encoding="utf-8")
    root = re.search(r":root\s*\{(.*?)\}", css, re.S).group(1)
    colours = _variables(css, root)
    assert "color-scheme: light" in root
    surfaces = ("bg", "bg-alt", "panel", "panel-2", "well")
    for fg in ("text", "text-2", "text-3", "accent", "blue", "amber", "red", "green"):
        for bg in surfaces:
            assert _contrast(colours[fg], colours[bg]) >= 4.5, (fg, bg)
    # A tone's text on its own tinted background (badges, tags, notes).
    for tone in ("red", "amber", "blue", "green"):
        assert _contrast(colours[tone], colours[f"{tone}-bg"]) >= 4.5, tone
    assert _contrast(colours["on-accent"], colours["accent"]) >= 4.5
    assert _contrast(colours["on-accent"], colours["accent-hover"]) >= 4.5


def test_fonts_are_self_hosted_pinned_and_licensed():
    import hashlib

    fonts = SITE / "fonts"
    pinned = {}
    for line in (fonts / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split()
        pinned[name] = digest
    assert pinned
    for name, digest in pinned.items():
        assert hashlib.sha256((fonts / name).read_bytes()).hexdigest() == digest, name
    assert {p.name for p in fonts.glob("*.woff2")} == set(pinned)
    for licence in ("OFL-Newsreader.txt", "OFL-PublicSans.txt", "OFL-DMMono.txt"):
        assert "SIL OPEN FONT LICENSE" in (fonts / licence).read_text(encoding="utf-8")
    css = (SITE / "css" / "site.css").read_text(encoding="utf-8")
    sources = re.findall(r"url\(\"?([^\")]+)\"?\)", css)
    assert sources
    for source in sources:
        assert not re.match(r"^(https?:)?//|^data:", source), source
        if source.startswith("../"):
            assert (SITE / "css" / source).resolve().is_file(), source


def test_every_acronym_is_explained():
    """The plan forbids unexplained acronyms on the landing page."""
    import html

    source = INDEX.read_text(encoding="utf-8")
    source = re.sub(r'<svg class="sprite".*?</svg>', "", source, flags=re.S)
    abbrs = {html.unescape(a) for a in re.findall(r'<abbr title="[^"]+">([^<]+)</abbr>', source)}
    visible = re.sub(r"<(script|style|title|desc)[^>]*>.*?</\1>", "", source, flags=re.S)
    text = html.unescape(re.sub(r"<[^>]+>", " ", visible))
    explained = set(re.findall(r"\(([A-Z][A-Za-z&]+)\)", text))
    explained |= set(re.findall(r"\b([A-Z][A-Z&]+)s? \(", text))
    allowed = {"US"}
    for word in set(re.findall(r"\b[A-Z][A-Z&]+s?\b", text)):
        stem = word[:-1] if word.endswith("s") and word[:-1] in abbrs | explained else word
        assert stem in abbrs | explained | allowed, f"unexplained acronym: {word}"
