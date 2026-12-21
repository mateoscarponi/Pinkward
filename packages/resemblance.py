"""Names one slip of the hand away from a very popular package."""

from __future__ import annotations

import re

# Measured on 2026-12-20 on 60,000 names of each registry: with the first 1,000, fewer than 3 in
# 1,000 resemble one of them. With the first 5,000 it is three times as many, mostly by chance.
VERY_POPULAR = 1000
MIN_LENGTH = 5  # shorter names resemble each other all the time


def one_slip(a: str, b: str) -> bool:
    """One letter added, missing or changed, or two neighbours swapped."""
    if len(a) == len(b):
        at = [i for i in range(len(a)) if a[i] != b[i]]
        if len(at) == 2:
            i, j = at
            return j == i + 1 and a[i] == b[j] and a[j] == b[i]
        return len(at) == 1
    long, short = (a, b) if len(a) > len(b) else (b, a)
    return len(long) == len(short) + 1 and any(
        long[:i] + long[i + 1 :] == short for i in range(len(long))
    )


def _shortened(name: str) -> set[str]:
    return {name} | {name[:i] + name[i + 1 :] for i in range(len(name))}


def _letters(name: str) -> str:
    """Without digits: ``boto`` and ``boto3`` are versions, not a slip."""
    return re.sub(r"\d", "", name).strip("-")


class Popular:
    """``names`` is the list of popular packages, most downloaded first."""

    def __init__(self, names: list[str]) -> None:
        self.names = set(names)
        self.index: dict[str, list[str]] = {}
        for name in names[:VERY_POPULAR]:
            if len(name) >= MIN_LENGTH:
                for short in _shortened(name):
                    self.index.setdefault(short, []).append(name)

    def resembled(self, name: str) -> str:
        """The very popular package ``name`` resembles; empty if none, or if it is popular too."""
        if name in self.names or len(name) < MIN_LENGTH:
            return ""
        for short in sorted(_shortened(name)):
            for other in self.index.get(short, ()):
                if _letters(other) != _letters(name) and one_slip(name, other):
                    return other
        return ""
