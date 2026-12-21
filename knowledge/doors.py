"""The ways in that ransomware groups use (``doors.yaml``)."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from .changes import PREFIX, TYPES
from .combinations import RESEARCH_REF
from .registry import get_knowledge_base
from .schema import FINGERPRINT_ID, SchemaError

PATH = Path(__file__).resolve().parent / "doors.yaml"
_KEYS = {"id", "name", "fingerprints", "why", "evidence"}


@dataclass(frozen=True)
class Door:
    id: str
    name: str
    fingerprints: tuple[str, ...]
    why: str
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class Doors:
    doors: tuple[Door, ...]
    not_seen: tuple[str, ...]


def load(path: Path = PATH) -> Doors:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != {"doors", "not_seen"} or not data["not_seen"]:
        raise SchemaError("doors.yaml: doors and not_seen, and nothing else")
    known = {fp.id for fp in get_knowledge_base().all()} | {PREFIX + type_id for type_id in TYPES}
    doors, taken = [], set()
    for item in data["doors"]:
        if set(item) != _KEYS or not FINGERPRINT_ID.match(str(item["id"])):
            raise SchemaError(f"doors.yaml: wrong keys in {item.get('id')}")
        fingerprints = set(item["fingerprints"])
        if not fingerprints or fingerprints - known or fingerprints & taken:
            raise SchemaError(f"doors.yaml: {item['id']}: unknown or repeated fingerprints")
        if not item["evidence"] or not all(RESEARCH_REF.match(ref) for ref in item["evidence"]):
            raise SchemaError(f"doors.yaml: {item['id']}: evidence must cite R<n>.<n>")
        taken |= fingerprints
        doors.append(
            Door(
                id=item["id"],
                name=item["name"],
                fingerprints=tuple(item["fingerprints"]),
                why=" ".join(item["why"].split()),
                evidence=tuple(item["evidence"]),
            )
        )
    return Doors(tuple(doors), tuple(data["not_seen"]))


@lru_cache(maxsize=1)
def get_doors() -> Doors:
    return load()
