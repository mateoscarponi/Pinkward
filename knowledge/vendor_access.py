"""How vendors get in, and what a review of each way in checks, as versioned data (ADR 0018).

The methods and their review checklists live in ``vendor_access.yaml`` next to the fingerprints, so
they are reviewed as data like the rest of the knowledge base. The file also names the knowledge
packs whose entries talk about vendors' remote access: their findings offer to record the vendor
who uses that way in. This module only loads and validates the file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .schema import PACKS, Reference, SchemaError

VENDOR_ACCESS_FILE = Path(__file__).resolve().parent / "vendor_access.yaml"
VERSION = 1
# The ways in, as the register names them (vendors.models.VendorAccess.Method).
METHODS = (
    "vpn",
    "remote_support",
    "shared_account",
    "api_key",
    "ai_agent",
    "connected_app",
    "other",
)
ITEM_ID = re.compile(r"^[a-z]+(-[a-z]+)*$")
ITEMS = (3, 8)
ITEM_LENGTH = (20, 120)
SUMMARY_LENGTH = (40, 400)
_METHOD_KEYS = {"summary", "review", "references"}


@dataclass(frozen=True)
class ReviewItem:
    id: str
    text: str


@dataclass(frozen=True)
class Method:
    id: str
    summary: str
    review: tuple[ReviewItem, ...]
    references: tuple[Reference, ...]

    @property
    def item_ids(self) -> tuple[str, ...]:
        return tuple(item.id for item in self.review)


@dataclass(frozen=True)
class VendorAccessData:
    packs: frozenset[str]
    methods: dict[str, Method]


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SchemaError(message)


def _text(value: Any, name: str, length: tuple[int, int]) -> str:
    _require(isinstance(value, str), f"{name} must be text")
    text = " ".join(value.split())
    low, high = length
    _require(low <= len(text) <= high, f"{name} must have {low} to {high} characters")
    return text


def _review(value: Any, name: str) -> tuple[ReviewItem, ...]:
    low, high = ITEMS
    _require(
        isinstance(value, list) and low <= len(value) <= high,
        f"{name}: review needs {low} to {high} checks",
    )
    items = []
    for index, item in enumerate(value):
        label = f"{name}.review[{index}]"
        _require(isinstance(item, dict) and set(item) == {"id", "text"}, f"{label}: id and text")
        _require(isinstance(item["id"], str) and ITEM_ID.match(item["id"]), f"{label}: bad id")
        items.append(ReviewItem(item["id"], _text(item["text"], f"{label}.text", ITEM_LENGTH)))
    ids = [item.id for item in items]
    _require(len(ids) == len(set(ids)), f"{name}: a check id is listed twice")
    return tuple(items)


def _references(value: Any, name: str) -> tuple[Reference, ...]:
    _require(isinstance(value, list) and value, f"{name}: at least one reference is required")
    references = []
    for ref in value:
        _require(isinstance(ref, dict) and set(ref) == {"title", "url"}, f"{name}: title/url")
        _require(
            isinstance(ref["url"], str) and ref["url"].startswith("https://"),
            f"{name}: reference URLs must use https",
        )
        references.append(Reference(_text(ref["title"], f"{name} reference", (5, 200)), ref["url"]))
    return tuple(references)


def _method(method_id: str, entry: Any) -> Method:
    _require(isinstance(entry, dict), f"{method_id} must be a mapping")
    unknown = set(entry) - _METHOD_KEYS
    _require(not unknown, f"{method_id}: unknown keys {sorted(unknown)}")
    missing = _METHOD_KEYS - set(entry)
    _require(not missing, f"{method_id}: missing keys {sorted(missing)}")
    return Method(
        id=method_id,
        summary=_text(entry["summary"], f"{method_id}.summary", SUMMARY_LENGTH),
        review=_review(entry["review"], method_id),
        references=_references(entry["references"], method_id),
    )


def parse(data: Any) -> VendorAccessData:
    _require(isinstance(data, dict), "the vendor access file must be a mapping")
    unknown = set(data) - {"version", "packs", "methods"}
    _require(not unknown, f"unknown keys {sorted(unknown)}")
    _require(data.get("version") == VERSION, f"version must be {VERSION}")
    packs = data.get("packs")
    _require(
        isinstance(packs, list) and packs and set(packs) <= set(PACKS),
        f"packs must list knowledge packs among {list(PACKS)}",
    )
    methods = data.get("methods")
    _require(isinstance(methods, dict), "methods must be a mapping")
    _require(
        set(methods) == set(METHODS),
        f"methods must define exactly {list(METHODS)}, found {sorted(methods)}",
    )
    return VendorAccessData(
        packs=frozenset(packs),
        methods={method_id: _method(method_id, methods[method_id]) for method_id in METHODS},
    )


def load(path: Path = VENDOR_ACCESS_FILE) -> VendorAccessData:
    with path.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    try:
        return parse(data)
    except SchemaError as exc:
        raise SchemaError(f"{path.name}: {exc}") from None


@lru_cache(maxsize=1)
def get() -> VendorAccessData:
    return load()


def method(method_id: str) -> Method | None:
    return get().methods.get(method_id)


def packs() -> frozenset[str]:
    """The knowledge packs whose services vendors often use as their way in."""
    return get().packs
