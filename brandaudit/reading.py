"""Find the addresses and phone numbers in an assistant's answer. Code only: no model reads it."""

from __future__ import annotations

import re

from knowledge.lookalikes import get_data
from lookalikes.variants import normalise, registrable

MAX_TEXT = 20_000
MAX_CLAIMS = 20

_URL = re.compile(r"h(?:tt|xx)ps?://([^\s/)\]>\"'`:?#]+)", re.IGNORECASE)
_EMAIL = re.compile(r"[\w.+-]{1,64}@([\w-]+(?:\.[\w-]+)+)")
_BARE = re.compile(r"(?<![\w@/.-])((?:[\w-]{1,63}\.){1,6}[^\W\d_]{2,24})(?![\w-])")
# Endings a bare name must have to be taken for an address: "Node.js" and "e.g" are not.
ENDINGS = frozenset(
    [
        "com", "net", "org", "edu", "gov", "mil", "int", "io", "ai", "app", "dev", "co", "info",
        "biz", "me", "us", "uk", "ca", "au", "nz", "ie", "de", "fr", "es", "it", "pt", "nl", "be",
        "ch", "at", "se", "no", "fi", "dk", "pl", "cz", "eu", "br", "ar", "mx", "cl", "pe", "uy",
        "in", "jp", "kr", "cn", "ru", "za", "online", "site", "shop", "store", "tech", "cloud",
        "support", "help", "click", "link", "xyz", "top", "live", "page", "web", "bank", "health",
        "test", "example",
    ]
)  # fmt: skip
_PHONE = re.compile(r"(?<![\w.,/-])\+?\(?\d[\d\s().\u2010-\u2013-]{6,18}\d(?![\w/])")
_DATE = re.compile(r"^(?:19|20)\d\d[-. ]\d\d?[-. ]\d\d?$|^\d\d?[-. ]\d\d?[-. ](?:19|20)\d\d$")


def _ascii(host: str) -> str:
    host = host.strip().strip(".").lower()
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return ""
    return normalise(host)


def digits(number: str) -> str:
    return re.sub(r"\D", "", number)


def domains(text: str) -> dict[str, str]:
    """{registrable domain: the first host name seen under it}, in order of appearance."""
    text = text[:MAX_TEXT].replace("[.]", ".").replace("(.)", ".")
    found: list[tuple[int, str]] = []
    for pattern in (_URL, _EMAIL, _BARE):
        for match in pattern.finditer(text):
            # In https://bank.example@evil.example/ the browser goes to the second name.
            host = _ascii(match.group(1).rpartition("@")[2])
            if pattern is _BARE and host.rpartition(".")[2] not in ENDINGS:
                continue
            if host:
                found.append((match.start(1), host))
    result: dict[str, str] = {}
    for _, host in sorted(found):
        domain = registrable(host, get_data())
        if domain:
            result.setdefault(domain, host)
    return dict(list(result.items())[:MAX_CLAIMS])


def phones(text: str) -> dict[str, str]:
    """{digits: the number as written}."""
    result: dict[str, str] = {}
    for match in _PHONE.finditer(re.sub(r"https?://\S+", " ", text[:MAX_TEXT])):
        written = " ".join(match.group(0).split())
        number = digits(written)
        if 8 <= len(number) <= 15 and not _DATE.match(written):
            result.setdefault(number, written[:40])
    return dict(list(result.items())[:MAX_CLAIMS])


def same_phone(one: str, other: str) -> bool:
    """With or without the country code: the last nine digits decide (all, when there are fewer)."""
    size = min(9, len(one), len(other))
    return size >= 7 and one[-size:] == other[-size:]
