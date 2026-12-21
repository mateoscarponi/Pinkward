"""Strict schema for knowledge-base fingerprints (ADR 0004).

A fingerprint describes how to *classify* an observation that is already inside a verified
scope, and how to remediate and detect abuse of that exposure. It never contains search
queries, exploit steps or credential lists.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

PACKS = (
    "web",
    "email",
    "remote-access",
    "data-stores",
    "cloud",
    "industrial-and-building",
    "medical",
    "cameras",
    "file-transfer",
    "business-servers",
    "ci-cd",
    "ai-services",
)
# Packs whose devices can be damaged by active traffic; they default to passive-only testing.
PROTECTED_PACKS = frozenset({"industrial-and-building", "medical"})
AUTHENTICATION = ("none", "optional", "required")
EXPLOITATION = ("none", "public", "active")
IMPACT = ("low", "medium", "high", "very_high")
TRANSPORTS = ("tcp", "udp")

TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
MITIGATION_ID = re.compile(r"^M\d{4}$")
RESEARCH_REF = re.compile(r"^R\d{1,2}\.\d{1,2}$")
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
FINGERPRINT_ID = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
# IDs replaced in ATT&CK for ICS v20 (research R1.3); kept out so mappings stay current.
LEGACY_TECHNIQUES = frozenset({"T0812", "T0855"})
LOCAL_SID_RANGE = range(1_000_000, 2_000_000)
# The same URL scheme serves Enterprise and ICS pages, which matters because ICS v20 IDs such as
# T1692.001 no longer look different from Enterprise ones (R1.3).
ATTACK_SITE = "https://attack.mitre.org"

_TOP_LEVEL = {
    "id",
    "name",
    "pack",
    "summary",
    "match",
    "authentication",
    "automatable",
    "exploitation",
    "human_impact",
    "attack",
    "remediation",
    "detection",
    "decoy",
    "cves",
    "references",
}
_REQUIRED = _TOP_LEVEL - {"detection", "decoy", "cves"}


class SchemaError(ValueError):
    pass


class Confidence(IntEnum):
    NONE = 0
    LOW = 1  # port matches, but the port is a vendor default not registered for this protocol
    MEDIUM = 2  # port and transport match an IANA-registered assignment
    HIGH = 3  # the data source reported the protocol, or vendor/product matched

    @property
    def label(self) -> str:
        return {
            0: "None",
            1: "Port only (low)",
            2: "Registered port (medium)",
            3: "Identified (high)",
        }[self.value]


@dataclass(frozen=True)
class Step:
    title: str
    detail: str


@dataclass(frozen=True)
class SuricataRule:
    sid: int
    msg: str
    rule: str


@dataclass(frozen=True)
class Reference:
    title: str
    url: str


@dataclass(frozen=True)
class CveRef:
    id: str
    vendors: tuple[str, ...]


@dataclass(frozen=True)
class Fingerprint:
    id: str
    name: str
    pack: str
    summary: str
    transports: tuple[str, ...]
    ports: tuple[int, ...]
    iana_registered: bool
    protocols: tuple[str, ...]
    products: tuple[str, ...]
    authentication: str
    automatable: bool
    exploitation: str
    exploitation_evidence: tuple[str, ...]
    human_impact: str
    techniques: tuple[str, ...]
    mitigations: tuple[str, ...]
    remediation: tuple[Step, ...]
    port_only: bool = True
    suricata: tuple[SuricataRule, ...] = ()
    decoy_template: str = ""
    decoy_notes: str = ""
    cves: tuple[CveRef, ...] = ()
    references: tuple[Reference, ...] = field(default_factory=tuple)

    @property
    def technique_links(self) -> list[tuple[str, str]]:
        return [(t, f"{ATTACK_SITE}/techniques/{t.replace('.', '/')}/") for t in self.techniques]

    @property
    def mitigation_links(self) -> list[tuple[str, str]]:
        return [(m, f"{ATTACK_SITE}/mitigations/{m}/") for m in self.mitigations]

    @property
    def category(self) -> str:
        """Former name of :attr:`pack`, kept for metrics and templates."""
        return self.pack

    @property
    def protected(self) -> bool:
        return self.pack in PROTECTED_PACKS

    def match_confidence(
        self, *, port: int, transport: str, protocol: str = "", vendor: str = "", product: str = ""
    ) -> Confidence:
        names = {part for part in re.split(r"[;,|\s]+", protocol.lower()) if part}
        if names & set(self.protocols):
            return Confidence.HIGH
        haystack = f"{vendor} {product}".lower()
        if self.products and any(needle in haystack for needle in self.products):
            return Confidence.HIGH
        if self.port_only and port in self.ports and transport.lower() in self.transports:
            return Confidence.MEDIUM if self.iana_registered else Confidence.LOW
        return Confidence.NONE


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SchemaError(message)


def _str_list(value: Any, name: str) -> tuple[str, ...]:
    _require(isinstance(value, list), f"{name} must be a list")
    _require(all(isinstance(item, str) and item.strip() for item in value), f"{name}: strings only")
    return tuple(item.strip() for item in value)


def parse_fingerprint(data: Any, source: str = "<memory>") -> Fingerprint:
    """Validate a mapping loaded from YAML and return a :class:`Fingerprint`."""
    try:
        return _parse(data)
    except SchemaError as exc:
        raise SchemaError(f"{source}: {exc}") from None


def _parse(data: Any) -> Fingerprint:
    _require(isinstance(data, dict), "a fingerprint must be a mapping")
    unknown = set(data) - _TOP_LEVEL
    _require(not unknown, f"unknown keys: {sorted(unknown)}")
    missing = _REQUIRED - set(data)
    _require(not missing, f"missing keys: {sorted(missing)}")

    fp_id = data["id"]
    _require(isinstance(fp_id, str) and FINGERPRINT_ID.match(fp_id), "id must be kebab-case")
    _require(data["pack"] in PACKS, f"pack must be one of {PACKS}")
    _require(data["authentication"] in AUTHENTICATION, f"authentication in {AUTHENTICATION}")
    _require(isinstance(data["automatable"], bool), "automatable must be true or false")
    _require(data["human_impact"] in IMPACT, f"human_impact must be one of {IMPACT}")
    for key in ("name", "summary"):
        _require(isinstance(data[key], str) and data[key].strip(), f"{key} must be text")

    match = data["match"]
    _require(isinstance(match, dict), "match must be a mapping")
    _require(
        set(match)
        <= {"transports", "ports", "iana_registered", "protocols", "products", "port_only"},
        "unknown keys in match",
    )
    transports = _str_list(match.get("transports", []), "match.transports")
    _require(transports and set(transports) <= set(TRANSPORTS), "match.transports: tcp/udp")
    ports = match.get("ports", [])
    _require(
        isinstance(ports, list)
        and ports
        and all(isinstance(p, int) and 0 < p < 65536 for p in ports),
        "match.ports must be a non-empty list of port numbers",
    )
    _require(isinstance(match.get("iana_registered"), bool), "match.iana_registered is required")
    protocols = tuple(p.lower() for p in _str_list(match.get("protocols", []), "match.protocols"))
    products = tuple(p.lower() for p in _str_list(match.get("products", []), "match.products"))
    port_only = match.get("port_only", True)
    _require(isinstance(port_only, bool), "match.port_only must be true or false")
    _require(port_only or protocols or products, "port_only: false needs protocols or products")

    exploitation = data["exploitation"]
    _require(isinstance(exploitation, dict), "exploitation must be a mapping")
    level = exploitation.get("level")
    _require(level in EXPLOITATION, f"exploitation.level must be one of {EXPLOITATION}")
    evidence = _str_list(exploitation.get("evidence", []), "exploitation.evidence")
    _require(all(RESEARCH_REF.match(ref) for ref in evidence), "evidence must cite R<n>.<n>")
    _require(level == "none" or evidence, "public or active exploitation must cite evidence")

    attack = data["attack"]
    _require(isinstance(attack, dict) and set(attack) == {"techniques", "mitigations"}, "attack")
    techniques = _str_list(attack["techniques"], "attack.techniques")
    mitigations = _str_list(attack["mitigations"], "attack.mitigations")
    _require(all(TECHNIQUE_ID.match(t) for t in techniques), "malformed ATT&CK technique ID")
    _require(not set(techniques) & LEGACY_TECHNIQUES, "legacy ATT&CK technique ID used")
    _require(all(MITIGATION_ID.match(m) for m in mitigations), "malformed ATT&CK mitigation ID")
    _require(techniques and mitigations, "attack mappings must not be empty")

    steps = data["remediation"]
    _require(isinstance(steps, list) and len(steps) >= 3, "remediation needs at least 3 steps")
    parsed_steps = []
    for step in steps:
        _require(isinstance(step, dict) and set(step) == {"title", "detail"}, "step: title/detail")
        _require(all(isinstance(step[k], str) and step[k].strip() for k in step), "step text")
        parsed_steps.append(Step(step["title"].strip(), " ".join(step["detail"].split())))

    suricata = ()
    if "detection" in data:
        detection = data["detection"]
        _require(isinstance(detection, dict) and set(detection) <= {"suricata"}, "detection")
        rules = []
        for rule in detection.get("suricata", []):
            _require(
                isinstance(rule, dict) and set(rule) == {"sid", "msg", "rule"}, "suricata rule"
            )
            _require(isinstance(rule["sid"], int) and rule["sid"] in LOCAL_SID_RANGE, "sid range")
            text = " ".join(rule["rule"].split())
            _require(f"sid:{rule['sid']};" in text, "rule text must contain its own sid")
            _require('msg:"' in text and "rev:" in text, "rule needs msg and rev")
            rules.append(SuricataRule(rule["sid"], rule["msg"], text))
        suricata = tuple(rules)

    decoy_template, decoy_notes = "", ""
    if "decoy" in data:
        decoy = data["decoy"]
        _require(isinstance(decoy, dict) and set(decoy) <= {"conpot_template", "notes"}, "decoy")
        decoy_template = decoy.get("conpot_template", "") or ""
        decoy_notes = " ".join((decoy.get("notes", "") or "").split())

    cves = []
    for cve in data.get("cves", []) or []:
        _require(isinstance(cve, dict) and set(cve) == {"id", "vendors"}, "cve: id and vendors")
        _require(isinstance(cve["id"], str) and CVE_ID.match(cve["id"]), "malformed CVE ID")
        cves.append(
            CveRef(cve["id"], tuple(v.lower() for v in _str_list(cve["vendors"], "vendors")))
        )

    references = []
    for ref in data["references"]:
        _require(isinstance(ref, dict) and set(ref) == {"title", "url"}, "reference: title/url")
        _require(str(ref["url"]).startswith("https://"), "reference URLs must use https")
        references.append(Reference(ref["title"], ref["url"]))
    _require(references, "at least one reference is required")

    return Fingerprint(
        id=fp_id,
        name=data["name"].strip(),
        pack=data["pack"],
        summary=" ".join(data["summary"].split()),
        transports=transports,
        ports=tuple(ports),
        iana_registered=match["iana_registered"],
        port_only=port_only,
        protocols=protocols,
        products=products,
        authentication=data["authentication"],
        automatable=data["automatable"],
        exploitation=level,
        exploitation_evidence=evidence,
        human_impact=data["human_impact"],
        techniques=techniques,
        mitigations=mitigations,
        remediation=tuple(parsed_steps),
        suricata=suricata,
        decoy_template=decoy_template,
        decoy_notes=decoy_notes,
        cves=tuple(cves),
        references=tuple(references),
    )
