"""Variants of a verified domain, and whether a name imitates it (ADR 0010).

Pure functions: no network and no database. ``variants`` lists the names an attacker could
register to look like a brand, by technique. ``classify`` says whether a name seen in the
certificate logs is one of them, and how, in plain words. Every variant ``variants`` generates
classifies back to its own technique (a test checks it), so what is looked up and what is
recognised never drift apart.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from knowledge.lookalikes import LookalikeData

# Techniques, in the order look-ups ask for them: the most deceptive first.
TECHNIQUES = {
    "other-script": "Letters from another alphabet",
    "look-alike": "Look-alike characters",
    "swap": "Two letters swapped",
    "missing": "A letter missing",
    "double": "A letter doubled",
    "keyboard": "A neighbouring key",
    "vowel": "Another vowel",
    "hyphen": "A hyphen added",
    "extra": "A letter added",
    "word": "Your name with another word",
    "ending": "Another ending",
    "ai-answer": "Given by an AI assistant",
}
# Found by the name search for brands of ``min_search_length`` letters or more: the name contains
# the brand, so exact look-ups for these would only repeat it.
SEARCH_COVERS = frozenset({"extra", "word", "ending"})
VOWELS = frozenset("aeiou")
NAME = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$"
)
LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


@dataclass(frozen=True)
class Brand:
    """The part of a verified domain that look-alikes imitate."""

    domain: str  # the registrable domain, for example example.com
    label: str  # example
    suffix: str  # com, or co.uk


@dataclass(frozen=True)
class Match:
    name: str  # the registrable look-alike, in ASCII (punycode for other alphabets)
    display: str  # how it reads
    techniques: tuple[str, ...]
    explanation: str


def normalise(value: str) -> str:
    """A lower-case host name without a wildcard or a trailing dot, or "" if it is not one."""
    name = value.strip().lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    return name if NAME.match(name) else ""


def split(name: str, data: LookalikeData) -> tuple[str, str] | None:
    """(first label, ending) of the registrable domain of ``name``: two labels, or three when the
    last two are a public suffix such as co.uk."""
    labels = name.split(".")
    if len(labels) < 2:
        return None
    if len(labels) >= 3 and ".".join(labels[-2:]) in data.public_suffixes:
        return labels[-3], ".".join(labels[-2:])
    return labels[-2], labels[-1]


def registrable(name: str, data: LookalikeData) -> str:
    parts = split(name, data)
    return f"{parts[0]}.{parts[1]}" if parts else ""


def brand_for(domain: str, data: LookalikeData) -> Brand | None:
    name = normalise(domain)
    parts = split(name, data) if name else None
    if parts is None or parts[0].startswith("xn--"):
        return None
    return Brand(domain=f"{parts[0]}.{parts[1]}", label=parts[0], suffix=parts[1])


def readable(label: str) -> str:
    """The label as people read it: punycode decoded, anything else unchanged."""
    if not label.startswith("xn--"):
        return label
    try:
        return label.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return label


def _ascii(label: str) -> str:
    """The punycode form of a label with letters of other alphabets, or "" if it cannot be one."""
    try:
        encoded = label.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return ""
    return encoded if LABEL.match(encoded) else ""


def _script(char: str) -> str:
    return unicodedata.name(char, "UNKNOWN").split()[0].title()


# --- Generating ----------------------------------------------------------------------------------


def _labels(brand: Brand, data: LookalikeData) -> dict[str, list[str]]:
    """Look-alike first labels of a brand, by technique."""
    b = brand.label
    found: dict[str, list[str]] = {technique: [] for technique in TECHNIQUES}
    found["missing"] = [b[:i] + b[i + 1 :] for i in range(len(b))]
    found["double"] = [b[:i] + b[i] + b[i:] for i in range(len(b)) if b[i] != "-"]
    found["swap"] = [
        b[:i] + b[i + 1] + b[i] + b[i + 2 :] for i in range(len(b) - 1) if b[i] != b[i + 1]
    ]
    around = data.neighbours()
    for i, char in enumerate(b):
        for key in sorted(around.get(char, ())):
            found["keyboard"].append(b[:i] + key + b[i + 1 :])
        if char in VOWELS:
            for vowel in sorted(VOWELS - {char}):
                if vowel not in around.get(char, ()):
                    found["vowel"].append(b[:i] + vowel + b[i + 1 :])
    found["extra"] = [b + letter for letter in "abcdefghijklmnopqrstuvwxyz"]
    found["hyphen"] = [b[:i] + "-" + b[i:] for i in range(1, len(b)) if "-" not in b[i - 1 : i + 1]]
    for letter, glyphs in data.look_alike.items():
        for i, char in enumerate(b):
            if char == letter:
                found["look-alike"] += [b[:i] + glyph + b[i + 1 :] for glyph in glyphs]
    for letter, glyphs in data.other_scripts.items():
        for i, char in enumerate(b):
            if char == letter:
                found["other-script"] += [_ascii(b[:i] + glyph + b[i + 1 :]) for glyph in glyphs]
    if b.isalpha() and all(char in data.other_scripts for char in b):
        whole = "".join(data.other_scripts[char][0] for char in b)  # one alphabet throughout
        found["other-script"].append(_ascii(whole))
    found["word"] = [
        name
        for word in data.words
        for name in (f"{b}-{word}", f"{word}-{b}", f"{b}{word}", f"{word}{b}")
    ]
    return found


def variants(brand: Brand, data: LookalikeData) -> dict[str, str]:
    """Every look-alike of ``brand`` this module recognises: name -> technique, most deceptive
    first. Names that are not valid DNS names are left out."""
    result: dict[str, str] = {}
    labels = _labels(brand, data)
    for technique in TECHNIQUES:
        if technique == "ending":
            for ending in data.endings:
                if ending != brand.suffix:
                    result.setdefault(f"{brand.label}.{ending}", technique)
            continue
        for label in labels[technique]:
            if label and label != brand.label and LABEL.match(label):
                result.setdefault(f"{label}.{brand.suffix}", technique)
    result.pop(brand.domain, None)
    return result


def lookups(brand: Brand, data: LookalikeData, *, limit: int, week: int) -> list[str]:
    """The certificate-log questions about the variants of ``brand`` in one run.

    Each question is a variant's first label under any ending (``examp1e.%``), so one question
    covers examp1e.com, examp1e.net and examp1e.co.uk alike. Half of ``limit`` always goes to the
    most deceptive variants (other alphabets and look-alike characters first); the rest walks
    through the other variants a window at a time, a different window each ``week``. Brands long
    enough for the name search skip what it already finds.
    """
    if limit <= 0:
        return []
    long = len(brand.label) >= data.min_search_length
    questions = [] if long else [f"{brand.label}.%"]  # the brand itself under other endings
    for name, technique in variants(brand, data).items():
        if technique == "ending" or (long and technique in SEARCH_COVERS):
            continue
        question = f"{name[: -len(brand.suffix) - 1]}.%"
        if question not in questions:
            questions.append(question)
    fixed = questions[: max(limit // 2, 1)]
    rest = questions[len(fixed) :]
    size = limit - len(fixed)
    if not rest or size <= 0:
        return fixed
    windows = -(-len(rest) // size)
    start = (week % windows) * size
    return fixed + rest[start : start + size]


# --- Recognising ---------------------------------------------------------------------------------


def _one_edit(label: str, brand: str, data: LookalikeData) -> tuple[str, str] | None:
    if len(label) == len(brand) - 1:
        for i in range(len(brand)):
            if brand[:i] + brand[i + 1 :] == label:
                return "missing", f'the letter "{brand[i]}" is missing'
    if len(label) == len(brand) + 1:
        for i in range(len(brand)):
            if label == brand[:i] + brand[i] + brand[i:] and brand[i] != "-":
                return "double", f'"{brand[i]}" is doubled'
        if label.startswith(brand):
            return "extra", f'an extra "{label[-1]}" at the end'
    if len(label) == len(brand):
        diff = [i for i in range(len(brand)) if label[i] != brand[i]]
        if (
            len(diff) == 2
            and diff[1] == diff[0] + 1
            and label[diff[0]] == brand[diff[1]]
            and label[diff[1]] == brand[diff[0]]
        ):
            return "swap", f'"{brand[diff[0]]}" and "{brand[diff[1]]}" are swapped'
        if len(diff) == 1:
            got, wanted = label[diff[0]], brand[diff[0]]
            if got in data.neighbours().get(wanted, ()):
                return "keyboard", f'"{got}" instead of "{wanted}", the key next to it'
            if got in VOWELS and wanted in VOWELS:
                return "vowel", f'"{got}" instead of "{wanted}"'
    return None


def _look_alike(label: str, brand: str, data: LookalikeData) -> tuple[str, str] | None:
    for letter, glyphs in data.look_alike.items():
        for glyph in glyphs:
            start = 0
            while (i := label.find(glyph, start)) != -1:
                if label[:i] + letter + label[i + len(glyph) :] == brand:
                    return "look-alike", f'"{glyph}" instead of "{letter}"'
                start = i + 1
    return None


def _other_script(text: str, brand: str, data: LookalikeData) -> tuple[str, str] | None:
    reverse = data.reverse_scripts()
    latin, swapped = [], []
    for char in text:
        if char.isascii():
            latin.append(char)
        elif char in reverse:
            latin.append(reverse[char])
            swapped.append(char)
        else:
            return None
    if not swapped or "".join(latin) != brand:
        return None
    scripts = sorted({_script(char) for char in swapped})
    if len(swapped) == len(text):
        return "other-script", f"written entirely in {' and '.join(scripts)} letters"
    letters = ", ".join(f'"{reverse[char]}"' for char in swapped)
    noun = "letter" if len(swapped) == 1 else "letters"
    return "other-script", f"{' and '.join(scripts)} {noun} in place of {letters}"


def classify(name: str, brand: Brand, data: LookalikeData, *, own=()) -> Match | None:
    """Whether ``name`` imitates ``brand``; ``own``: the organization's verified domains."""
    name = normalise(name)
    if not name:
        return None
    for domain in (brand.domain, *own):
        if name == domain or name.endswith("." + domain):
            return None
    parts = split(name, data)
    if parts is None:
        return None
    label, suffix = parts
    domain = f"{label}.{suffix}"
    text = readable(label)
    other_ending = suffix != brand.suffix
    found = None
    if label == brand.label:
        found = None if not other_ending else ("ending", "")
    elif text != label:
        found = _other_script(text, brand.label, data)
    else:
        found = (
            _look_alike(label, brand.label, data)
            or (
                ("hyphen", "a hyphen added")
                if "-" in label and label.replace("-", "") == brand.label
                else None
            )
            or _one_edit(label, brand.label, data)
            or _word(label, brand.label, data)
        )
    if found is None:
        return None
    technique, words = found
    techniques = [technique]
    if other_ending and technique != "ending":
        techniques.append("ending")
    ending = f"ends in .{suffix} instead of .{brand.suffix}"
    explanation = words if technique != "ending" else f"it {ending}"
    if other_ending and technique != "ending":
        explanation = f"{words}, and it {ending}"
    display = f"{text}.{suffix}" if text != label else domain
    return Match(
        name=domain, display=display, techniques=tuple(techniques), explanation=explanation
    )


def _word(label: str, brand: str, data: LookalikeData) -> tuple[str, str] | None:
    if brand not in label or label == brand:
        return None
    rest = [part.strip("-") for part in label.split(brand, 1)]
    words = [part for part in rest if part]
    if len(words) == 1 and words[0] in data.words:
        return "word", f'your name with "{words[0]}"'
    return None
