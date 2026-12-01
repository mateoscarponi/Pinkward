"""Load and query the knowledge base."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from .schema import Confidence, Fingerprint, SchemaError, parse_fingerprint

FINGERPRINT_DIR = Path(__file__).resolve().parent / "fingerprints"


@dataclass(frozen=True)
class Match:
    fingerprint: Fingerprint
    confidence: Confidence


class KnowledgeBase:
    def __init__(self, fingerprints: list[Fingerprint]):
        ids = [fp.id for fp in fingerprints]
        if len(ids) != len(set(ids)):
            raise SchemaError("duplicate fingerprint ids")
        sids = [rule.sid for fp in fingerprints for rule in fp.suricata]
        if len(sids) != len(set(sids)):
            raise SchemaError("duplicate Suricata SIDs across fingerprints")
        self._by_id = {fp.id: fp for fp in sorted(fingerprints, key=lambda f: f.id)}

    def __len__(self) -> int:
        return len(self._by_id)

    def all(self) -> list[Fingerprint]:
        return list(self._by_id.values())

    def packs(self) -> dict[str, list[Fingerprint]]:
        grouped: dict[str, list[Fingerprint]] = {}
        for fp in self._by_id.values():
            grouped.setdefault(fp.pack, []).append(fp)
        return grouped

    def get(self, fingerprint_id: str) -> Fingerprint | None:
        return self._by_id.get(fingerprint_id)

    def classify(
        self, *, port: int, transport: str, protocol: str = "", vendor: str = "", product: str = ""
    ) -> Match | None:
        """Return the best-matching fingerprint for an observation, or ``None``."""
        best: Match | None = None
        for fp in self._by_id.values():
            confidence = fp.match_confidence(
                port=port, transport=transport, protocol=protocol, vendor=vendor, product=product
            )
            if confidence and (best is None or confidence > best.confidence):
                best = Match(fp, confidence)
        return best

    def cve_ids(self) -> set[str]:
        return {cve.id for fp in self._by_id.values() for cve in fp.cves}


def load_directory(directory: Path = FINGERPRINT_DIR) -> KnowledgeBase:
    fingerprints = []
    for path in sorted(directory.rglob("*.yaml")):
        with path.open(encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
        fingerprint = parse_fingerprint(data, source=path.name)
        if fingerprint.id != path.stem:
            raise SchemaError(f"{path.name}: id must match the file name")
        if path.parent != directory and fingerprint.pack != path.parent.name:
            raise SchemaError(f"{path.name}: pack must match the folder {path.parent.name}")
        fingerprints.append(fingerprint)
    return KnowledgeBase(fingerprints)


@lru_cache(maxsize=1)
def get_knowledge_base() -> KnowledgeBase:
    return load_directory()


def definition(key: str):
    """What a finding refers to: a fingerprint, or a surface-change type (ADR 0007).

    Findings opened by surface monitoring use keys such as ``change:new-host``; every other
    finding names a fingerprint. Both answer the same questions (summary, plan, ATT&CK links,
    references and the inputs of the prioritisation model).
    """
    from .changes import PREFIX, resolve

    if key.startswith(PREFIX):
        return resolve(key)
    return get_knowledge_base().get(key)
