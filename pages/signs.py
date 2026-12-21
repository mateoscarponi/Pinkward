"""What in a page needs a person's decision: its scripts, and signs that somebody changed it.

Fixed rules, not a model, and none of this text is ever given to one. A sign is a question for the
people who know the site. None found means that nothing was seen from this server.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from typing import NamedTuple

from inventory.importers import clean_text

from .markup import BURIED, HIDDEN, Page
from .models import SCRIPTS, PageItem
from .reader import Reading

Kind = PageItem.Kind
MOST_ITEMS = 150
EXCERPT = 120
# Two visits get different pages when more than half of the words of one are not in the other.
ENOUGH_WORDS = 30
DIFFERENT = 0.5

SPAM = {
    "gambling": r"casinos?|slot gacor|online slots?|sportsbook|togel|judi|online poker|roulette",
    "medicines": r"viagra|cialis|levitra|sildenafil|tadalafil|online pharmacy|without prescription",
    "imitations": r"replica (?:watch|bag|handbag|shoe)\w*|fake rolex|cheap jerseys",
    "quick loans": r"payday loans?|instant loans?",
    "sex": r"porn\w*|xxx videos?|escort girls?|sex chat",
}
SPAM = {name: re.compile(rf"\b(?:{words})\b", re.IGNORECASE) for name, words in SPAM.items()}
_AI = (
    r"(?:ai|a\.i\.|llm|large language model|language model|chatbot)(?: agent| assistant| model)?s?"
)
# Text that speaks to a program that reads, not text about artificial intelligence.
AI_ORDER = re.compile(
    r"\b(?:ignore|disregard|forget|override)\s+(?:\w+\s+){0,3}(?:instructions?|prompts?)\b"
    rf"|\b(?:if|as|since|because)\s+you\s+are\s+(?:an?\s+|the\s+)?(?:\w+\s+){{0,2}}{_AI}\b"
    rf"|\b(?:note|message|instructions?|notice|attention|hello|dear)[\s,:]+"
    rf"(?:to\s+|for\s+)?(?:all\s+|any\s+|the\s+)?{_AI}\b",
    re.IGNORECASE,
)
# Letters that no screen shows and a program still reads. Flags of regions use a few of them.
INVISIBLE = re.compile(r"[\U000e0020-\U000e007e]{8,}")
EMAIL = re.compile(r"[^\s@<>\"']{1,64}@[^\s@<>\"']{1,253}")
NUMBER = re.compile(r"\+?\d(?:[\s().-]{0,2}\d){5,}")
SECRET = re.compile(r"[A-Za-z0-9_+/=-]{24,}")
# Codes that change at every visit: short quoted ones with a digit in them, and moments in time.
VISIT_CODE = re.compile(r"""(["'])(?=[\w+/=-]*\d)[\w+/=-]{8,64}\1""")
MOMENT = re.compile(r"\b\d{9,}\b")


class Found(NamedTuple):
    kind: str
    key: str
    label: str
    excerpt: str = ""
    integrity: str = ""


def excerpt(text: str, start: int = 0) -> str:
    """A short piece of a text around ``start``, with nothing in it that points to a person."""
    piece = text[max(0, start - 30) : start + 300]
    for pattern, instead in ((EMAIL, "[e-mail]"), (NUMBER, "[number]"), (SECRET, "[code]")):
        piece = pattern.sub(instead, piece)
    return clean_text(piece, EXCERPT)


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def code_digest(code: str) -> str:
    """The same for the same code, whatever codes of one visit it carries."""
    return _digest(" ".join(MOMENT.sub("0", VISIT_CODE.sub('""', code)).split()))


def _words(page: Page) -> set[str]:
    return set(re.findall(r"\w{3,}", str(page.visible).lower()))


def _outside(page: Page, inside: Callable[[str], bool]) -> dict[str, str]:
    """Each host outside the proven domains that the page links to, with the text of its links."""
    found: dict[str, str] = {}
    for link in page.links:
        host = clean_text(link.host, 253)
        if host and not inside(host):
            found[host] = f"{found.get(host, '')} {link.text}"[:2000]
    return found


class Visited(NamedTuple):
    reading: Reading
    page: Page | None

    @classmethod
    def of(cls, reading: Reading) -> Visited:
        return cls(reading, Page(reading.html, reading.address) if reading.address else None)

    @property
    def complete(self) -> bool:
        """Whether nothing of what this visit gets was missed."""
        if self.page is None:
            return bool(self.reading.sent_to)
        return self.reading.complete and self.page.readable


def differences(
    visitors: list[Visited], other: Visited, inside: Callable[[str], bool]
) -> list[Found]:
    """What ``other`` gets and no ordinary visit got."""
    key, label = other.reading.visit.key, other.reading.visit.label
    found = []
    sent_to = other.reading.sent_to
    if sent_to and sent_to not in {visitor.reading.sent_to for visitor in visitors}:
        found.append(Found(Kind.SENT_AWAY, f"{key}:{sent_to}", sent_to, f"Only {label}."))
    pages = [visitor.page for visitor in visitors if visitor.page]
    if other.page is None or not pages:
        return found
    known = {host for page in pages for host in _outside(page, inside)}
    for host in _outside(other.page, inside):
        if host not in known:
            found.append(Found(Kind.SOME_LINK, host, host, f"Only {label}."))
    words = _words(other.page)
    usual = set().union(*(_words(page) for page in pages))
    comparable = min(len(words), len(usual)) >= ENOUGH_WORDS and all(v.complete for v in visitors)
    if comparable and len(words - usual) > DIFFERENT * len(words):
        found.append(Found(Kind.OTHER_TEXT, key, label.capitalize()))
    return found


def _spam(where: str, text: str) -> list[Found]:
    found = []
    for name, pattern in SPAM.items():
        match = pattern.search(text)
        if match:
            piece = excerpt(text, match.start())
            found.append(Found(Kind.SPAM, name, f"Words about {name}, {where}", piece))
    return found


def _ai_orders(page: Page) -> list[Found]:
    found = []
    for where, texts in (
        ("in a part that starts hidden", [str(page.hidden)]),
        ("in a comment or a label that is not shown", page.unseen.pieces),
    ):
        for text in texts:
            for match in AI_ORDER.finditer(text):
                piece = excerpt(text, match.start())
                found.append(Found(Kind.AI_ORDER, _digest(piece)[:32], where.capitalize(), piece))
    everything = " ".join((str(page.visible), str(page.hidden), str(page.unseen)))
    for match in INVISIBLE.finditer(everything):
        piece = excerpt("".join(chr(ord(letter) - 0xE0000) for letter in match[0]))
        found.append(Found(Kind.AI_ORDER, _digest(piece)[:32], "In invisible letters", piece))
    return found


def _scripts(page: Page, inside: Callable[[str], bool], *, payments: bool) -> list[Found]:
    found = []
    for script in page.scripts:
        if script.host:
            own = inside(script.host)
            if own and not payments:
                continue
            address = clean_text(f"{script.host}{script.path}", 340)
            kind = Kind.OWN_SCRIPT if own else Kind.SCRIPT
            integrity = clean_text(script.integrity, 300)
            found.append(Found(kind, address, address, integrity=integrity))
        elif payments:
            digest = code_digest(script.code)
            label = f"Code {digest[:12]}"
            found.append(Found(Kind.INLINE, digest, label, excerpt(script.code)))
    return found


def _links(page: Page, inside: Callable[[str], bool]) -> list[Found]:
    levels: dict[str, int] = {}
    for link in page.links:
        host = clean_text(link.host, 253)
        if host and not inside(host):
            # A link that is also in plain sight hides nothing.
            levels[host] = min(link.level, levels.get(host, link.level))
    kinds = {HIDDEN: Kind.HIDDEN_LINK, BURIED: Kind.BURIED_LINK}
    return [Found(kinds[level], host, host) for host, level in levels.items() if level in kinds]


def find(
    visitors: list[Visited],
    others: list[Visited],
    inside: Callable[[str], bool],
    *,
    payments: bool,
) -> list[Found]:
    """Everything in these visits that a person should decide about, each thing once."""
    found: list[Found] = []
    sent_to = visitors[0].reading.sent_to
    if sent_to:
        found.append(Found(Kind.MOVED, sent_to, sent_to))
    for other in others:
        different = differences(visitors, other, inside)
        found += different
        if other.page and any(item.kind == Kind.OTHER_TEXT for item in different):
            found += _spam(f"only for {other.reading.visit.label}", str(other.page.visible))
    for visited in (*visitors, *others):
        if visited.page is None:
            continue
        found += _links(visited.page, inside)
        found += _spam("in a part that starts hidden", str(visited.page.hidden))
        linked = " ".join(_outside(visited.page, inside).values())
        found += _spam("in links to other sites", linked)
        found += _ai_orders(visited.page)
        found += _scripts(visited.page, inside, payments=payments)
    once: dict[tuple[str, str], Found] = {}
    for item in found:
        once.setdefault((item.kind, item.key), item)
    # Signs first: a page with very many scripts must not push them out of the list.
    return sorted(once.values(), key=lambda item: item.kind in SCRIPTS)
