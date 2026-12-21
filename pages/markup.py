"""What a page says, read as data: its scripts, its links and the text a visitor does not see.

Only what the page itself carries is known. A part hidden by a separate style file, or added by a
script, is not, and the screen says so.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

# Elements that never close.
VOID = frozenset(
    [
        "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
        "track", "wbr",
    ]
)  # fmt: skip
CLOSED_BY_THE_NEXT = frozenset(["p", "li", "dt", "dd", "option", "tr", "td", "th"])
CLOSES_A_PARAGRAPH = frozenset(
    [
        "address", "article", "aside", "blockquote", "div", "dl", "fieldset", "footer", "form", "h1",
        "h2", "h3", "h4", "h5", "h6", "header", "hr", "main", "nav", "ol", "p", "pre", "section",
        "table", "ul",
    ]
)  # fmt: skip
RUNS = frozenset(
    [
        "", "module", "text/javascript", "application/javascript", "application/x-javascript",
        "text/ecmascript", "application/ecmascript",
    ]
)  # fmt: skip
# Parts that start hidden: menus, tabs and pop-ups do this too. Animations start transparent, so
# transparency is not even that.
STARTS_HIDDEN = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?![.\d])")
# Parts put where nobody looks. Honest pages do it only for screen readers.
OFF_SCREEN = re.compile(r"(?:left|right|top|text-indent|margin-left|margin-top)\s*:\s*-\d{3,}")
TINY = re.compile(r"(?:^|[;\s{])(?:height|width)\s*:\s*[01](?:px)?\s*(?:;|$|!)")
CUT = re.compile(r"overflow\s*:\s*hidden")
FOR_SCREEN_READERS = re.compile(r"screen-?reader|sr-only|visually-?hidden|assistive", re.IGNORECASE)
RULE = re.compile(r"([.#])([\w-]{1,80})\s*\{([^{}]{1,2000})\}")
PROSE = 20  # letters: a shorter attribute is a label, not a text
NOT_PROSE = frozenset(["style", "class", "srcset", "sizes", "d", "points"])
LONGEST_LEFTOVER = 5_000
MOST_TEXT = 200_000

SEEN, HIDDEN, BURIED = 0, 1, 2


@dataclass(frozen=True)
class Script:
    host: str  # "" for code written in the page
    path: str = ""
    integrity: str = ""
    code: str = ""


@dataclass
class Link:
    host: str
    level: int
    text: str = ""


@dataclass
class _Text:
    """Pieces of text up to a total, so that a hostile page cannot fill the memory."""

    pieces: list[str] = field(default_factory=list)
    size: int = 0

    def add(self, text: str) -> None:
        if text.strip() and self.size < MOST_TEXT:
            self.pieces.append(text)
            self.size += len(text)

    def __str__(self) -> str:
        return " ".join(self.pieces)


def _how_hidden(style: str) -> int:
    style = style.lower()
    if OFF_SCREEN.search(style) or (TINY.search(style) and CUT.search(style)):
        return BURIED
    return HIDDEN if STARTS_HIDDEN.search(style) else SEEN


class Page(HTMLParser):
    def __init__(self, html: str, address: str):
        super().__init__(convert_charrefs=True)
        self.base = address
        self.scripts: list[Script] = []
        self.links: list[Link] = []
        self.visible, self.hidden, self.unseen = _Text(), _Text(), _Text()
        self.readable = True
        self._rules: dict[str, int] = {}
        self._open: list[tuple[str, int]] = []
        self._how_many: dict[str, int] = {}
        self._link: Link | None = None
        self._code: list[str] | None = None
        self._style: list[str] | None = None
        try:
            self.feed(html)
            # What is left never closed. html.parser walks it again from every "<", so a long one
            # would take hours: the page counts as read in part.
            if len(self.rawdata) <= LONGEST_LEFTOVER:
                self.close()
            else:
                self.readable = False
        except AssertionError:  # html.parser gives up on some broken declarations
            self.readable = False

    # -- the tree -----------------------------------------------------------------------------

    @property
    def _level(self) -> int:
        return self._open[-1][1] if self._open else SEEN

    def _pop(self) -> None:
        tag, _ = self._open.pop()
        self._how_many[tag] -= 1

    def _own_level(self, tag: str, attributes: dict[str, str]) -> int:
        classes = attributes.get("class", "")
        names = [f".{name}" for name in classes.split()[:50]] + [f"#{attributes.get('id', '')}"]
        level = max(
            _how_hidden(attributes.get("style", "")),
            HIDDEN if "hidden" in attributes or tag == "template" else SEEN,
            *(self._rules.get(name, SEEN) for name in names),
        )
        if level == BURIED and FOR_SCREEN_READERS.search(classes):
            return HIDDEN
        return level

    def handle_starttag(self, tag, attrs):
        attributes = {name: value or "" for name, value in attrs}
        if self._open:
            top = self._open[-1][0]
            if (top == tag and tag in CLOSED_BY_THE_NEXT) or (
                top == "p" and tag in CLOSES_A_PARAGRAPH
            ):
                self._pop()
        level = max(self._level, self._own_level(tag, attributes))
        for name, value in attributes.items():
            if name in NOT_PROSE or name.startswith("on"):
                continue
            if len(value) >= PROSE and " " in value.strip():
                self.unseen.add(value)
        if tag == "base" and attributes.get("href"):
            self.base = self._address(attributes["href"]) or self.base
        elif tag == "a":
            address = self._address(attributes.get("href", ""))
            host = _host(address)
            self._link = Link(host, level) if host else None
            if self._link:
                self.links.append(self._link)
        elif tag == "script":
            self._script(attributes)
        elif tag == "style":
            self._style = []
        if tag not in VOID:
            self._open.append((tag, level))
            self._how_many[tag] = self._how_many.get(tag, 0) + 1

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)  # HTML ignores the slash, except where it changes nothing

    def handle_endtag(self, tag):
        if tag == "a":
            self._link = None
        elif tag == "script" and self._code is not None:
            code = "".join(self._code)
            if code.strip():
                self.scripts.append(Script("", code=code))
            self._code = None
        elif tag == "style" and self._style is not None:
            for mark, name, style in RULE.findall("".join(self._style)):
                level = _how_hidden(style)
                if level:
                    self._rules[mark + name] = level
            self._style = None
        if self._how_many.get(tag):
            while self._open and self._open[-1][0] != tag:
                self._pop()
            self._pop()

    # -- what it holds ------------------------------------------------------------------------

    def _address(self, value: str) -> str:
        try:
            return urljoin(self.base, value.strip())
        except ValueError:
            return ""

    def _script(self, attributes: dict[str, str]) -> None:
        if attributes.get("type", "").split(";")[0].strip().lower() not in RUNS:
            return
        source = attributes.get("src", "").strip()
        if not source:
            self._code = []
            return
        if source.lower().startswith("data:"):
            self.scripts.append(Script("", code=source))
            return
        address = self._address(source)
        host = _host(address)
        if host:
            path = urlsplit(address).path or "/"
            integrity = " ".join(attributes.get("integrity", "").split())
            self.scripts.append(Script(host, path, integrity))

    def handle_data(self, data):
        if self._code is not None:
            self._code.append(data)
            return
        if self._style is not None:
            self._style.append(data)
            return
        if self._open and self._open[-1][0] == "script":
            return  # data for a script, not text of the page
        (self.hidden if self._level else self.visible).add(data)
        if self._link is not None and len(self._link.text) < 300:
            self._link.text += data

    def handle_comment(self, data):
        self.unseen.add(data)


def _host(address: str) -> str:
    """The host of a web address, with its port when it is an unusual one; "" for anything else."""
    try:
        parts = urlsplit(address)
        port = parts.port
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not host or len(host) > 253:
        return ""
    return host if port in (None, 80, 443) else f"{host}:{port}"
