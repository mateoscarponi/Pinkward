"""Compare the version a service reports with the versions a flaw affects.

Three answers, never two: *affected*, *fixed* or *unknown*. A wrong "fixed" would hide a door that
is open, so anything that does not clearly compare is unknown. A version read from a banner is a
hint: makers sometimes fix a flaw without changing it.
"""

from __future__ import annotations

import re

AFFECTED, FIXED, UNKNOWN = "affected", "fixed", "unknown"
# "7.2.5", "9.8(4)40", "10.2.0-h3", "13.1-49.15", "v7.4.2 build2571"
_VERSION = re.compile(r"\d{1,8}(?:(?:\.|-h?|\(|\)\.?)\d{1,8}|\))*")
_YEAR = 1990  # "2021.0" (a marketing year) never compares with "13.0"


def parse(text: str) -> tuple[int, ...] | None:
    match = _VERSION.search(str(text or ""))
    if match is None:
        return None
    numbers = tuple(int(part) for part in re.findall(r"\d+", match.group()))
    return numbers[:8]


def _key(version: tuple[int, ...]) -> tuple[int, ...]:
    return version + (0,) * (8 - len(version))


def _same_scheme(a: tuple[int, ...], b: tuple[int, ...]) -> bool:
    return (a[0] >= _YEAR) == (b[0] >= _YEAR)


def verdict(version: str, ranges: list[dict]) -> str:
    """Whether ``version`` is in one of ``ranges``: dicts with ``from`` and one of ``before`` (not
    included), ``upto`` (included) or neither (that version alone), or with ``fix`` alone: a
    release of an older line that has the fix.

    *Fixed* needs proof: a release at or after the fix of its own line, or one newer than every
    affected release. A line nobody mentions is unknown.
    """
    own = parse(version)
    if own is None or len(own) < 2:
        return UNKNOWN  # "7" could be any release of the line
    affected, same_line, newest = False, False, []
    for entry in ranges:
        if "fix" in entry:
            fix = parse(entry["fix"])
            if fix and _same_scheme(own, fix) and own[:3] == fix[:3] and _key(own) >= _key(fix):
                return FIXED
            continue
        start = parse(entry.get("from") or "0") or (0,)
        before = parse(entry.get("before") or "")
        last = before or parse(entry.get("upto") or "") or start
        if not _same_scheme(own, last):
            continue
        below = _key(own) < _key(before) if before else own[: len(last)] <= last
        if below and _key(own) >= _key(start):
            affected = True
        same_line = same_line or (not below and own[:2] == last[:2])
        newest.append(not below)
    if affected:
        return AFFECTED
    return FIXED if same_line or (newest and all(newest)) else UNKNOWN
