"""Network ownership data (ADR 0011): shared providers and the words ignored in names.

The data lives in ``networks.yaml`` next to the fingerprints, so it is reviewed as data. This
module only loads and validates it; ``networks.services`` uses it.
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

NETWORKS_FILE = Path(__file__).resolve().parent / "networks.yaml"
VERSION = 1
WORD = re.compile(r"^[a-z0-9]{2,40}$")
_SPLIT = re.compile(r"[^a-z0-9]+")


def words(text: str) -> list[str]:
    """Lower-case words of a name, accents removed: "Saltmarsh-Logistics, Ltd." -> [saltmarsh,
    logistics, ltd]."""
    plain = unicodedata.normalize("NFKD", text or "").encode("ascii", "ignore").decode("ascii")
    return [word for word in _SPLIT.split(plain.lower()) if word]


@dataclass(frozen=True)
class Provider:
    name: str
    asns: frozenset[int]
    words: frozenset[str]


@dataclass(frozen=True)
class NetworkData:
    company_words: frozenset[str]
    providers: tuple[Provider, ...]

    def provider_for(
        self, *, asn: int | None = None, names: tuple[str, ...] = ()
    ) -> Provider | None:
        """The shared provider that routes ``asn`` or whose word appears in one of ``names``."""
        found = set()
        for name in names:
            found.update(words(name))
        for provider in self.providers:
            if asn is not None and asn in provider.asns:
                return provider
            if provider.words & found:
                return provider
        return None

    def name_words(self, name: str) -> set[str]:
        """The words of a name that identify it: legal forms and network words left out."""
        return {word for word in words(name) if word not in self.company_words}


def parse(data: Any) -> NetworkData:
    if not isinstance(data, dict):
        raise SchemaError("networks.yaml must be a mapping")
    unknown = set(data) - {"version", "company_words", "shared_providers"}
    if unknown:
        raise SchemaError(f"unknown keys in networks.yaml: {sorted(unknown)}")
    if data.get("version") != VERSION:
        raise SchemaError(f"networks.yaml version must be {VERSION}")
    company = data.get("company_words")
    if not isinstance(company, list) or not company:
        raise SchemaError("company_words must be a non-empty list")
    for word in company:
        if not isinstance(word, str) or not WORD.match(word):
            raise SchemaError(f"invalid company word: {word!r}")
    raw = data.get("shared_providers")
    if not isinstance(raw, list) or not raw:
        raise SchemaError("shared_providers must be a non-empty list")
    providers, seen_asns = [], set()
    for item in raw:
        if not isinstance(item, dict) or set(item) - {"name", "asns", "words"}:
            raise SchemaError(f"invalid provider entry: {item!r}")
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise SchemaError("every provider needs a name")
        asns = item.get("asns")
        if not isinstance(asns, list) or not asns:
            raise SchemaError(f"{name}: asns must be a non-empty list")
        for asn in asns:
            if not isinstance(asn, int) or isinstance(asn, bool) or not 0 < asn < 2**32:
                raise SchemaError(f"{name}: invalid AS number {asn!r}")
            if asn in seen_asns:
                raise SchemaError(f"{name}: AS{asn} is listed twice")
            seen_asns.add(asn)
        provider_words = item.get("words", [])
        if not isinstance(provider_words, list):
            raise SchemaError(f"{name}: words must be a list")
        for word in provider_words:
            if not isinstance(word, str) or not WORD.match(word):
                raise SchemaError(f"{name}: invalid word {word!r}")
        providers.append(Provider(name.strip(), frozenset(asns), frozenset(provider_words)))
    return NetworkData(company_words=frozenset(company), providers=tuple(providers))


def load(path: Path = NETWORKS_FILE) -> NetworkData:
    with path.open(encoding="utf-8") as handle:
        return parse(yaml.safe_load(handle))


@lru_cache(maxsize=1)
def get_data() -> NetworkData:
    return load()
