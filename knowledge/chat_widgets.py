"""Chat widgets of web pages, as versioned data: ``chat_widgets.yaml`` (research R50).

This module only loads and validates the file; ``pages.chatbots`` looks for the marks in the pages
that were already read.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .mail_senders import RESERVED
from .schema import SchemaError

CHAT_WIDGETS_FILE = Path(__file__).resolve().parent / "chat_widgets.yaml"
VERSION = 1
MARK = re.compile(r"(?P<host>(?:[a-z0-9-]+\.)+[a-z]{2,})/[A-Za-z0-9._/-]*")


@dataclass(frozen=True)
class Widget:
    name: str
    marks: tuple[str, ...]
    source: str
    training: bool = False


def parse(data: Any) -> tuple[Widget, ...]:
    if not isinstance(data, dict) or set(data) != {"version", "widgets"}:
        raise SchemaError("chat_widgets.yaml has version and widgets only")
    if data["version"] != VERSION:
        raise SchemaError(f"chat_widgets.yaml version must be {VERSION}")
    if not isinstance(data["widgets"], list) or not data["widgets"]:
        raise SchemaError("widgets must be a non-empty list")
    widgets, seen = [], set()
    for item in data["widgets"]:
        if not isinstance(item, dict) or set(item) - {"training"} != {"name", "marks", "source"}:
            raise SchemaError(f"invalid widget entry: {item!r}")
        name, training = item["name"], item.get("training", False)
        if not isinstance(name, str) or not 0 < len(name) <= 80 or name in seen:
            raise SchemaError(f"every widget needs a name of its own: {name!r}")
        if not str(item["source"]).startswith("https://"):
            raise SchemaError(f"{name}: source must be an https address")
        if not isinstance(item["marks"], list) or not item["marks"]:
            raise SchemaError(f"{name}: marks must be a non-empty list")
        for mark in item["marks"]:
            match = MARK.fullmatch(str(mark))
            if match is None or mark in seen:
                raise SchemaError(f"{name}: invalid or repeated mark {mark!r}")
            if training is not match["host"].endswith(RESERVED):
                raise SchemaError(f"{name}: documentation domains are for training entries only")
            seen.add(mark)
        seen.add(name)
        widgets.append(Widget(name, tuple(item["marks"]), item["source"], training))
    return tuple(widgets)


def load(path: Path = CHAT_WIDGETS_FILE) -> tuple[Widget, ...]:
    with path.open(encoding="utf-8") as handle:
        return parse(yaml.safe_load(handle))


@lru_cache(maxsize=1)
def widgets() -> tuple[Widget, ...]:
    return load()
