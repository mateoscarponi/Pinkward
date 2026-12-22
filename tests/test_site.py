"""The project site in site/: strict CSP, no third parties, working links, budget, contrast.

The checks of the built pages need ``site/dist`` (``cd site && npm ci && npm run build``). Without
it they are skipped, except where SITE_REQUIRED is set: the Site job of the CI builds it first.
"""

import html
import os
import re
from functools import cache
from html.parser import HTMLParser
from pathlib import Path

import pytest

SITE = Path(__file__).resolve().parent.parent / "site"
DIST = SITE / "dist"
SOURCE = SITE / "src"
STYLES = SOURCE / "styles" / "site.css"

built = pytest.mark.skipif(
    not (DIST / "index.html").is_file() and not os.environ.get("SITE_REQUIRED"),
    reason="the site is not built on this computer",
)


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags: list[tuple[str, dict]] = []
        self.ids: list[str] = []
        self.inline: list[str] = []
        self._in = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.tags.append((tag, attrs))
        if "id" in attrs:
            self.ids.append(attrs["id"])
        self._in = tag

    def handle_data(self, data):
        if self._in in ("script", "style") and data.strip():
            self.inline.append(data)

    def handle_endtag(self, tag):
        self._in = None


@cache
def pages() -> dict[str, Page]:
    """Every built page, by its address on the site."""
    found = {}
    for path in DIST.rglob("*.html"):
        parser = Page()
        parser.feed(path.read_text(encoding="utf-8"))
        found["/" + path.relative_to(DIST).as_posix().removesuffix("index.html")] = parser
    return found


def written() -> dict[str, Page]:
    """The pages written for the site, without the ones made from the repository's documents."""
    return {name: page for name, page in pages().items() if not name.startswith("/docs/")}


@built
def test_the_pages_are_there():
    expected = {"/", "/what-it-checks/", "/how-it-works/", "/limits/", "/demo/", "/install/"}
    expected |= {"/questions/", "/contribute/", "/about/", "/docs/", "/docs/threat-model/"}
    assert expected <= set(pages())
    for name, page in pages().items():
        assert [tag for tag, _ in page.tags].count("h1") == 1, name
        assert dict(page.tags)["html"]["lang"] == "en", name


@built
def test_content_security_policy_is_strict():
    for name, page in pages().items():
        metas = [
            a
            for t, a in page.tags
            if t == "meta" and a.get("http-equiv", "").lower() == "content-security-policy"
        ]
        assert len(metas) == 1, name
        parts = [part.split() for part in metas[0]["content"].split(";") if part.strip()]
        policy = {part[0]: part[1:] for part in parts}
        assert policy["default-src"] == ["'none'"]
        for directive in ("script-src", "style-src", "img-src", "font-src"):
            assert policy[directive] == ["'self'"], (name, directive)
        assert policy["connect-src"] == ["'none'"]


@built
def test_no_inline_code_or_styles():
    for name, page in pages().items():
        assert not page.inline, name
        for tag, attrs in page.tags:
            assert tag != "style", name
            assert "style" not in attrs, (name, tag)
            assert not any(attribute.startswith("on") for attribute in attrs), (name, tag)
            if tag == "script":
                assert attrs.get("src"), "scripts must be files"


@built
def test_no_third_party_resources():
    for name, page in pages().items():
        for tag, attrs in page.tags:
            if tag == "a":
                continue
            for attribute in ("src", "href", "srcset"):
                value = attrs.get(attribute) or ""
                assert not re.search(r"(^|,\s*)(https?:)?//", value), (name, tag, value)


@built
def test_local_links_and_anchors_resolve():
    for name, page in pages().items():
        assert len(page.ids) == len(set(page.ids)), name
        for _tag, attrs in page.tags:
            for value in (attrs.get("src"), attrs.get("href")):
                if not value or re.match(r"^(https?:|mailto:)", value):
                    continue
                path, _, anchor = value.partition("#")
                if path.startswith("/tutorial/"):
                    assert (SITE.parent / "tutorial" / "index.html").is_file()
                    continue
                target = path or name
                if target not in pages():
                    assert (DIST / target.lstrip("/")).is_file(), (name, value)
                elif anchor:
                    assert anchor in pages()[target].ids, (name, value)
            for attribute in ("aria-controls", "aria-labelledby", "aria-describedby"):
                for ref in (attrs.get(attribute) or "").split():
                    assert ref in page.ids, (name, attribute, ref)


@built
def test_external_links_are_https_and_isolated():
    for name, page in pages().items():
        for tag, attrs in page.tags:
            href = attrs.get("href") or ""
            if tag == "a" and href.startswith("http"):
                rel = set((attrs.get("rel") or "").split())
                assert {"noopener", "noreferrer"} <= rel, (name, href)
                if not name.startswith("/docs/"):
                    assert href.startswith("https://"), (name, href)


@built
def test_script_budget():
    assert sum(path.stat().st_size for path in DIST.rglob("*.js")) < 200 * 1024


def test_the_model_has_all_its_pictures():
    """The renderer can lose the graphics card halfway; an empty picture weighs almost nothing."""
    ground = SOURCE / "ground"
    names = {
        f"{view}-{mode}" for view in ("wide", "small") for mode in ("night", "day", "sky", "data")
    }
    assert {path.stem for path in ground.glob("*.webp")} == names | {"company-day", "ward"}
    for name in names | {"company-day"}:
        assert 40 * 1024 < (ground / f"{name}.webp").stat().st_size < 400 * 1024, name
    for view in ("wide", "small"):
        assert sum(path.stat().st_size for path in ground.glob(f"{view}-*")) < 1200 * 1024, view


def test_the_repository_address_is_never_written_in_the_code():
    """It comes from the workflow or from the copy's own remote, so a fork links to the fork."""
    for path in [*SOURCE.rglob("*.astro"), *SOURCE.rglob("*.ts"), *SOURCE.rglob("*.js")]:
        for owner in re.findall(r"github\.com/([\w.-]+)", path.read_text(encoding="utf-8")):
            raise AssertionError((path.name, owner))


def test_only_documentation_addresses_appear():
    for path in [*SOURCE.rglob("*.astro"), *SOURCE.rglob("*.ts"), *SOURCE.rglob("*.js")]:
        text = re.sub(r'\bd="[^"]*"', "", path.read_text(encoding="utf-8"))  # drawings
        for ip in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", text):
            assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")), (path.name, ip)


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
    """The pages use the light Ledger palette: every text colour on every surface it sits on."""
    css = STYLES.read_text(encoding="utf-8")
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

    fonts = SOURCE / "fonts"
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
    css = STYLES.read_text(encoding="utf-8")
    sources = re.findall(r"url\(\"?([^\")]+)\"?\)", css)
    assert sources
    for source in sources:
        assert not re.match(r"^(https?:)?//|^data:", source), source
        if source.startswith("../"):
            assert (STYLES.parent / source).resolve().is_file(), source


def _unexplained(source: str) -> set[str]:
    source = re.sub(r'<svg class="sprite".*?</svg>', "", source, flags=re.S)
    abbrs = {html.unescape(a) for a in re.findall(r'<abbr title="[^"]+">([^<]+)</abbr>', source)}
    hidden = r"<(script|style|title|desc|code|pre)[^>]*>.*?</\1>"
    visible = re.sub(hidden, "", source, flags=re.S)
    text = html.unescape(re.sub(r"<[^>]+>", " ", visible))
    explained = set(re.findall(r"\(([A-Z][A-Za-z&]+)\)", text))
    explained |= set(re.findall(r"\(([A-Z][A-Z&]+), ", text))
    explained |= set(re.findall(r"\b([A-Z][A-Z&]+)s? \(", text))
    missing = set()
    for word in set(re.findall(r"\b[A-Z][A-Z&]+s?\b", text)):
        stem = word[:-1] if word.endswith("s") and word[:-1] in abbrs | explained else word
        if stem not in abbrs | explained | {"US", "AI", "ETHICS", "LICENSE"}:
            missing.add(word)
    return missing - {"IT"} if "Harborlight IT Services" in text else missing


@built
def test_every_acronym_is_explained():
    """No unexplained acronyms on the pages written for people who don't work in security."""
    for name in written():
        path = DIST / name.lstrip("/")
        path = path / "index.html" if name.endswith("/") else path
        assert not _unexplained(path.read_text(encoding="utf-8")), name


def test_the_site_says_what_the_code_does():
    """Two sentences the site once had and the code never did (posture/checks.py connects to
    proven web hosts at level 0; no retest reads the version of a VPN)."""
    text = " ".join(
        " ".join(path.read_text(encoding="utf-8").split())
        for path in sorted(SOURCE.rglob("*"))
        if path.suffix in {".astro", ".js", ".ts"}
    ).lower()
    for wrong in (
        "sends nothing to your systems",
        "sending nothing to your systems",
        "the version is fixed",
        "version fixed",
    ):
        assert wrong not in text, wrong
    safety = (SOURCE / "sections" / "Safety.astro").read_text(encoding="utf-8")
    assert "visits your proven web hosts once a day" in safety
