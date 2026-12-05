"""Look-alike domain data (ADR 0010): endings, words, look-alike characters and keyboard rows.

The data lives in ``lookalikes.yaml`` next to the fingerprints, so it is reviewed as data. This
module only loads and validates it; ``lookalikes.variants`` generates and classifies names.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .schema import SchemaError

LOOKALIKES_FILE = Path(__file__).resolve().parent / "lookalikes.yaml"
VERSION = 1
_KEYS = {
    "version",
    "min_search_length",
    "endings",
    "words",
    "public_suffixes",
    "look_alike",
    "other_scripts",
    "keyboard",
}
LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
SUFFIX = re.compile(r"^[a-z0-9-]{2,63}\.[a-z]{2,63}$")


@dataclass(frozen=True)
class LookalikeData:
    min_search_length: int
    endings: tuple[str, ...]
    words: tuple[str, ...]
    public_suffixes: frozenset[str]
    look_alike: dict[str, tuple[str, ...]]  # letter -> ASCII look-alikes
    other_scripts: dict[str, tuple[str, ...]]  # letter -> letters of other alphabets
    keyboard: tuple[str, ...]

    def reverse_scripts(self) -> dict[str, str]:
        """Each letter of another alphabet, mapped to the Latin letter it imitates."""
        return {glyph: letter for letter, glyphs in self.other_scripts.items() for glyph in glyphs}

    def neighbours(self) -> dict[str, set[str]]:
        """The keys around each key of the keyboard rows (left, right, above and below)."""
        around: dict[str, set[str]] = {}
        for row_index, row in enumerate(self.keyboard):
            for column, key in enumerate(row):
                near = around.setdefault(key, set())
                for other_row in (row_index - 1, row_index, row_index + 1):
                    if not 0 <= other_row < len(self.keyboard):
                        continue
                    line = self.keyboard[other_row]
                    for other_column in (column - 1, column, column + 1):
                        if 0 <= other_column < len(line) and line[other_column] != key:
                            near.add(line[other_column])
        return around


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SchemaError(message)


def _labels(value: Any, name: str) -> tuple[str, ...]:
    _require(isinstance(value, list) and value, f"{name} must be a non-empty list")
    _require(
        all(isinstance(item, str) and LABEL.match(item) for item in value),
        f"{name}: each entry is a lower-case DNS label",
    )
    _require(len(set(value)) == len(value), f"{name}: duplicate entries")
    return tuple(value)


def _glyph_map(value: Any, name: str, *, ascii_only: bool) -> dict[str, tuple[str, ...]]:
    _require(isinstance(value, dict) and value, f"{name} must be a non-empty mapping")
    result = {}
    for letter, glyphs in value.items():
        _require(
            isinstance(letter, str) and len(letter) == 1 and "a" <= letter <= "z",
            f"{name}: keys are single Latin letters, found {letter!r}",
        )
        _require(
            isinstance(glyphs, list) and glyphs and all(isinstance(g, str) and g for g in glyphs),
            f"{name}.{letter}: a non-empty list of characters",
        )
        for glyph in glyphs:
            _require(glyph != letter, f"{name}.{letter}: a letter is not its own look-alike")
            if ascii_only:
                _require(
                    re.fullmatch(r"[a-z0-9]{1,2}", glyph) is not None,
                    f"{name}.{letter}: ASCII look-alikes are one or two letters or digits",
                )
            else:
                _require(
                    len(glyph) == 1 and not glyph.isascii(),
                    f"{name}.{letter}: one character of another alphabet",
                )
                _require(
                    unicodedata.category(glyph) == "Ll",
                    f"{name}.{letter}: {glyph!r} is not a lower-case letter",
                )
        result[letter] = tuple(glyphs)
    return result


def parse(data: Any) -> LookalikeData:
    _require(isinstance(data, dict), "the look-alike file must be a mapping")
    unknown, missing = set(data) - _KEYS, _KEYS - set(data)
    _require(not unknown, f"unknown keys {sorted(unknown)}")
    _require(not missing, f"missing keys {sorted(missing)}")
    _require(data["version"] == VERSION, f"unsupported version {data['version']!r}")
    length = data["min_search_length"]
    _require(
        isinstance(length, int) and not isinstance(length, bool) and 3 <= length <= 20,
        "min_search_length is a number from 3 to 20",
    )
    suffixes = data["public_suffixes"]
    _require(
        isinstance(suffixes, list)
        and suffixes
        and all(isinstance(s, str) and SUFFIX.match(s) for s in suffixes),
        "public_suffixes: two-label endings such as co.uk",
    )
    keyboard = data["keyboard"]
    _require(
        isinstance(keyboard, list)
        and keyboard
        and all(isinstance(row, str) and re.fullmatch(r"[a-z0-9]+", row) for row in keyboard),
        "keyboard: rows of lower-case letters and digits",
    )
    scripts = _glyph_map(data["other_scripts"], "other_scripts", ascii_only=False)
    reverse = [glyph for glyphs in scripts.values() for glyph in glyphs]
    _require(len(reverse) == len(set(reverse)), "other_scripts: a character imitates one letter")
    return LookalikeData(
        min_search_length=length,
        endings=_labels(data["endings"], "endings"),
        words=_labels(data["words"], "words"),
        public_suffixes=frozenset(suffixes),
        look_alike=_glyph_map(data["look_alike"], "look_alike", ascii_only=True),
        other_scripts=scripts,
        keyboard=tuple(keyboard),
    )


def load(path: Path = LOOKALIKES_FILE) -> LookalikeData:
    with path.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    try:
        return parse(data)
    except SchemaError as exc:
        raise SchemaError(f"{path.name}: {exc}") from None


@lru_cache(maxsize=1)
def get_data() -> LookalikeData:
    return load()
