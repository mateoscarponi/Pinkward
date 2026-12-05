"""Common mail services (ADR 0012): their own signing and bounce domains, and a hint each.

The data lives in ``mail_senders.yaml`` next to the fingerprints, so it is reviewed as data. This
module only loads and validates it; ``dmarc.senders`` names the senders of a report with it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .schema import SchemaError

MAIL_SENDERS_FILE = Path(__file__).resolve().parent / "mail_senders.yaml"
VERSION = 1
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
# Names reserved for documentation (RFC 2606): the only ones a training entry may use, and never
# one a real entry may use.
RESERVED = ("example.com", "example.net", "example.org", "test")


def _reserved(domain: str) -> bool:
    return any(domain == name or domain.endswith("." + name) for name in RESERVED)


@dataclass(frozen=True)
class Service:
    name: str
    domains: tuple[str, ...]
    hint: str
    training: bool = False

    def matches(self, domain: str) -> bool:
        return any(domain == own or domain.endswith("." + own) for own in self.domains)


@dataclass(frozen=True)
class Catalog:
    services: tuple[Service, ...]

    def service_for(self, domains, *, training: bool = False) -> Service | None:
        """The first service that one of ``domains`` belongs to. Training entries answer only
        for training organizations."""
        for domain in domains:
            name = (domain or "").strip().lower().rstrip(".")
            if not name:
                continue
            for service in self.services:
                if service.training and not training:
                    continue
                if service.matches(name):
                    return service
        return None


def parse(data: Any) -> Catalog:
    if not isinstance(data, dict):
        raise SchemaError("mail_senders.yaml must be a mapping")
    unknown = set(data) - {"version", "services"}
    if unknown:
        raise SchemaError(f"unknown keys in mail_senders.yaml: {sorted(unknown)}")
    if data.get("version") != VERSION:
        raise SchemaError(f"mail_senders.yaml version must be {VERSION}")
    raw = data.get("services")
    if not isinstance(raw, list) or not raw:
        raise SchemaError("services must be a non-empty list")
    services, seen = [], set()
    for item in raw:
        if not isinstance(item, dict) or set(item) - {"name", "domains", "hint", "training"}:
            raise SchemaError(f"invalid service entry: {item!r}")
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise SchemaError("every service needs a name")
        hint = item.get("hint")
        if not isinstance(hint, str) or not hint.strip() or len(hint) > 300:
            raise SchemaError(f"{name}: hint must be text of at most 300 characters")
        training = item.get("training", False)
        if not isinstance(training, bool):
            raise SchemaError(f"{name}: training is true or false")
        domains = item.get("domains")
        if not isinstance(domains, list) or not domains:
            raise SchemaError(f"{name}: domains must be a non-empty list")
        for domain in domains:
            if not isinstance(domain, str) or not DOMAIN.match(domain):
                raise SchemaError(f"{name}: invalid domain {domain!r}")
            if domain in seen:
                raise SchemaError(f"{name}: {domain} is listed twice")
            if training != _reserved(domain):
                raise SchemaError(
                    f"{name}: {domain} must be a documentation domain if and only if the entry "
                    "is for training"
                )
            seen.add(domain)
        services.append(Service(name.strip(), tuple(domains), " ".join(hint.split()), training))
    return Catalog(services=tuple(services))


def load(path: Path = MAIL_SENDERS_FILE) -> Catalog:
    with path.open(encoding="utf-8") as handle:
        return parse(yaml.safe_load(handle))


@lru_cache(maxsize=1)
def get_catalog() -> Catalog:
    return load()
