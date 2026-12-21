"""Read one page of the organization's own site, as different visitors would ask for it.

Every request goes through the egress guard: a proven host, signed rules at level 1, their hours
and their rate. A redirect is followed only while it stays inside the proven domains; the name of
any other host is written down and never contacted, not even to look it up. No script is run, and
nothing that the page asks for is fetched.
"""

from __future__ import annotations

import re
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import NamedTuple
from urllib.parse import quote, urljoin, urlsplit

from validation import probes
from validation.egress import EgressDenied, EgressGuard, TestingStopped, WindowClosed
from validation.models import Level

PAGE_LIMIT = 1024 * 1024
MOST_HOPS = 5
REDIRECTS = frozenset({301, 302, 303, 307, 308})
# Decoders that read any bytes in a time that grows with their length.
CHARSET = re.compile(
    r"utf-?8|(?:iso-8859|windows|cp)-?\d{1,4}|shift_jis|euc-(?:jp|kr)|gb(?:2312|k|18030)|big5|koi8-r",
    re.IGNORECASE,
)
DECLARED = re.compile(rb"""<meta[^>]{0,200}charset\s*=\s*["']?([\w-]{1,20})""", re.IGNORECASE)


class Visit(NamedTuple):
    """A way of asking for the page. All of them give Pinkward's own name."""

    key: str
    label: str
    headers: dict[str, str] = {}
    note: str = ""


VISITOR = Visit("visitor", "an ordinary visit")
FROM_SEARCH = Visit(
    "from-search", "a visit that comes from a search", {"Referer": "https://www.google.com/"}
)
# It says who it is, and that it wants what a search engine gets. It never claims to be one.
LIKE_SEARCH = Visit("like-search", "a visit like a search engine's", note="reading like Googlebot")
OTHERS = (FROM_SEARCH, LIKE_SEARCH)


@dataclass
class Reading:
    visit: Visit
    address: str = ""  # of the page that answered, after its redirects
    html: str = ""
    complete: bool = False
    sent_to: str = ""  # a host outside the proven domains, never contacted
    problem: str = field(default="")


Ask = Callable[..., probes.HttpResponse]


def _whole(raw: bytes) -> tuple[bytes, bool]:
    """The body of a chunked answer, and whether its end arrived."""
    pieces, start = [], 0
    while (end := raw.find(b"\r\n", start, start + 200)) >= 0:
        try:
            size = int(raw[start:end].split(b";")[0], 16)
        except ValueError:
            break
        if size <= 0:
            return b"".join(pieces), size == 0
        start = end + 2 + size
        pieces.append(raw[end + 2 : start])
        start += 2
    return b"".join(pieces), False


def body_of(response: probes.HttpResponse) -> tuple[str, bool]:
    """The text of the page and whether all of it arrived."""
    headers = response.headers
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body, complete = _whole(response.body)
    else:
        body, complete = response.body, response.ended
        length = headers.get("content-length", "")
        if length.isascii() and length.isdigit():
            complete = len(body) >= int(length[:12])
    declared = re.search(r"charset=[\"']?([\w-]+)", headers.get("content-type", ""), re.IGNORECASE)
    in_page = DECLARED.search(body[:2048])
    charset = declared[1] if declared else in_page[1].decode("ascii", "replace") if in_page else ""
    if not CHARSET.fullmatch(charset):
        charset = "utf-8"
    try:
        return body.decode(charset, errors="replace"), complete
    except LookupError:
        return body.decode("utf-8", errors="replace"), complete


def _next(address: str, location: str) -> tuple[str, int, str] | None:
    """Host, port and path of a redirect, or None when it is not a plain web address."""
    try:
        parts = urlsplit(urljoin(address, location.strip()))
        host = (parts.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
        port = parts.port or {"http": 80, "https": 443}[parts.scheme]
    except (ValueError, KeyError):
        return None
    if not host or port not in (80, 443):
        return None
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=~")
    if parts.query:
        path += "?" + quote(parts.query, safe="/%:@!$&'()*+,;=~?")
    return host, port, path


def read(
    guard: EgressGuard,
    host: str,
    path: str,
    visit: Visit,
    *,
    inside: Callable[[str], bool],
    pause: Callable[[], None],
    ask: Ask | None = None,
) -> Reading:
    """Ask for ``https://host/path`` as ``visit``. Only the emergency stop and the end of the signed
    hours are raised; anything else that goes wrong is the reading's ``problem``."""
    ask = ask or probes.http_request
    port, path = 443, quote(path, safe="/%:@!$&'()*+,;=~")
    for _ in range(MOST_HOPS):
        response, problem = None, "Its name leads to no address."
        for ip in guard.resolver(host)[:2]:
            pause()
            try:
                response = ask(
                    guard,
                    ip,
                    port,
                    hostname=host,
                    path=path,
                    level=Level.SAFE_ACTIVE,
                    action="http-page",
                    headers=visit.headers,
                    note=visit.note,
                    limit=PAGE_LIMIT,
                )
                break
            except (TestingStopped, WindowClosed):
                raise
            except EgressDenied as exc:
                return Reading(visit, problem=f"Our own safety rules stopped the visit: {exc}.")
            except (OSError, ssl.SSLError):
                problem = "It did not answer."
        if response is None:
            return Reading(visit, problem=problem)
        address = f"{'https' if port == 443 else 'http'}://{host}{path}"
        if response.status in REDIRECTS:
            target = _next(address, response.headers.get("location", ""))
            if target is None:
                return Reading(visit, problem="It sends visits to an address we cannot follow.")
            host, port, path = target
            if not inside(host):
                return Reading(visit, sent_to=host[:253])
            continue
        kind = response.headers.get("content-type", "text/html").lower()
        if response.status != 200:
            return Reading(visit, problem=f"It answered with code {response.status}.")
        if "html" not in kind:
            return Reading(visit, problem="What it answered is not a web page.")
        if response.headers.get("content-encoding", "identity").lower() != "identity":
            return Reading(visit, problem="It sent a compressed page that we did not ask for.")
        html, complete = body_of(response)
        return Reading(visit, address, html, complete)
    return Reading(visit, problem="It sends visits from one address to another without end.")
