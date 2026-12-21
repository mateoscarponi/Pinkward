"""What a home page says about the software behind it (R27.1).

It reads the page the posture checks already downloaded: no other request is made, no list of
plugins is tried, and nothing is asked that a visitor's browser would not ask (D27.1). A page may
hide its version or get it wrong, so the answer always says where it was read.
"""

from __future__ import annotations

import re

HOME_BYTES = 512 * 1024
MAX_PLUGINS = 40
_VERSION = r"(\d{1,3}(?:\.\d{1,4}){1,3})"
_META = re.compile(r"<meta\b[^>]{0,400}>", re.I)
_GENERATOR = re.compile(r"""name\s*=\s*["']?generator["'\s>]""", re.I)
_CONTENT = re.compile(r"""content\s*=\s*(?:"([^"]{1,200})"|'([^']{1,200})')""", re.I)
_WP_CORE = re.compile(r"/wp-includes/[\w./-]{1,120}\?ver=" + _VERSION + r"""(?=["'&\s])""")
_WP_PLUGIN = re.compile(r"/wp-content/plugins/([a-z0-9][a-z0-9_-]{0,80})/", re.I)
_DRUPAL = re.compile(r"/core/misc/drupal\.js\?v=" + _VERSION)
_JOOMLA = re.compile(r"/media/(?:system|vendor/joomla-custom-elements)/js/", re.I)
# Sites a company runs for its customers: it updates the software, not the owner of the site.
MANAGED = (
    ("Wix", re.compile(r"static\.wixstatic\.com|static\.parastorage\.com")),
    ("Squarespace", re.compile(r"static1?\.squarespace\.com|assets\.squarespace\.com")),
    ("Shopify", re.compile(r"cdn\.shopify\.com/(?:s|shopifycloud)/")),
    ("WordPress.com", re.compile(r"\bs[0-2]\.wp\.com/(?:_static|wp-content/mu-plugins)")),
    ("Webflow", re.compile(r"assets(?:-global)?\.website-files\.com")),
)


def _generators(text: str) -> list[str]:
    found = []
    for match in _META.finditer(text):
        content = _CONTENT.search(match.group())
        if content and _GENERATOR.search(match.group()):
            found.append(content.group(1) or content.group(2))
    return found


def _found(product: str, version: str = "", source: str = "", **more) -> dict:
    return {"product": product, "version": version, "source": source, **more}


def read(body: bytes, headers: dict[str, str] | None = None) -> dict:
    """{"product", "version", "source", "plugins", "managed"}, or {} when nothing is recognised."""
    text = body.decode("utf-8", "replace")
    for name, pattern in MANAGED:
        if pattern.search(text):
            return _found(name, managed=True)
    generators = _generators(text)
    header = (headers or {}).get("x-generator", "")[:200]
    named = " | ".join([*generators, header])
    if "/wp-content/" in text or "/wp-includes/" in text or "WordPress" in named:
        plugins = sorted({slug.lower() for slug in _WP_PLUGIN.findall(text)})[:MAX_PLUGINS]
        if match := re.search(r"WordPress " + _VERSION, named):
            return _found("WordPress", match.group(1), "the page's generator tag", plugins=plugins)
        # Each file carries its own number; the core's is the one most of its files share.
        versions = _WP_CORE.findall(text)
        common = max(sorted(set(versions)), key=versions.count, default="")
        if versions.count(common) >= 2 and _plausible(common):
            return _found("WordPress", common, "the files the page loads", plugins=plugins)
        return _found("WordPress", plugins=plugins)
    if (match := _DRUPAL.search(text)) or "Drupal" in named:
        if match:
            return _found("Drupal", match.group(1), "a file the page loads")
        major = re.search(r"Drupal (\d{1,2})\b", named)
        return _found("Drupal", major.group(1) if major else "", "the page's generator tag")
    if "Joomla!" in named or _JOOMLA.search(text):
        return _found("Joomla")  # it never says its version on a page
    return {}


def _plausible(version: str) -> bool:
    """Bundled libraries (jQuery 3.7.1) also load from the core's folder."""
    return int(version.split(".")[0]) >= 4
