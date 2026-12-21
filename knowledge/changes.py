"""Surface-change types: the changes that open a finding when monitoring sees them (ADR 0007).

The types live in ``changes.yaml``, next to the fingerprints, so their priorities and plans are
reviewed as data, like the rest of the knowledge base. A finding opened by a change refers to its
type with a key such as ``change:new-host``, or ``change:check-regressed:dmarc`` for one posture
check. Fingerprint IDs never contain a colon, so the two kinds of key cannot collide.

A change type offers the attributes the prioritisation model and the finding pages read from a
fingerprint (exploitation, automatable, human impact, plan, ATT&CK links and references), so a
change finding is assessed and explained exactly like an exposure finding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .schema import (
    ATTACK_SITE,
    EXPLOITATION,
    IMPACT,
    LEGACY_TECHNIQUES,
    MITIGATION_ID,
    RESEARCH_REF,
    TECHNIQUE_ID,
    Reference,
    SchemaError,
    Step,
)

CHANGES_FILE = Path(__file__).resolve().parent / "changes.yaml"
VERSION = 1
PREFIX = "change:"
# The types the monitoring code opens findings for. The file defines exactly these.
TYPES = (
    "new-host",
    "name-servers-changed",
    "mail-servers-changed",
    "certificate-expiring",
    "certificate-new-issuer",
    "check-regressed",
    "not-in-inventory",
    "lookalike-domain",
    "dmarc-spoofing",
    "dmarc-sender-failing",
    "cloud-storage-public",
    "cloud-firewall-open",
    "cloud-database-public",
    "cloud-ai-keys",
    "end-of-support",
    "vendor-access-expired",
    "vendor-access-unreviewed",
    "page-tampered",
    "page-script-new",
    "reported-by-tool",
    "tripwire-touched",
)
# Types with one finding per subject on the same asset: the key ends with the subject's id, as
# ``change:lookalike-domain:42`` (ADR 0010), ``change:dmarc-spoofing:7`` for a verified domain
# (ADR 0012), ``change:vendor-access-expired:5`` for a vendor access (ADR 0018),
# ``change:page-tampered:3`` for a web page (ADR 0024), ``change:reported-by-tool:81`` for one
# result of a scanner (ADR 0026) or ``change:tripwire-touched:2`` for a tripwire (ADR 0031).
PER_SUBJECT = frozenset(
    {
        "lookalike-domain",
        "dmarc-spoofing",
        "dmarc-sender-failing",
        "vendor-access-expired",
        "vendor-access-unreviewed",
        "page-tampered",
        "page-script-new",
        "reported-by-tool",
        "tripwire-touched",
    }
)
# Types that no scan, check or retest can confirm, and what closes each one: they follow a record
# people keep, the vendor access register (ADR 0018), or an event that already happened, somebody
# touching a tripwire (ADR 0031), or something only another tool looked at (ADR 0026).
REPORTED = "reported-by-tool"
_REGISTER = "the access is reviewed or ended in the vendor register"
RECORDED = {
    "vendor-access-expired": _REGISTER,
    "vendor-access-unreviewed": _REGISTER,
    "tripwire-touched": "a person writes on the tripwire's page what they found",
    REPORTED: "a newer file of the tool that reported it no longer lists it",
}
PLACEHOLDERS = frozenset({"name", "before", "after", "date", "fix"})
CSF_CODE = re.compile(r"^(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}$")
CHECK_ID = re.compile(r"^[a-z][a-z_]*$")
_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")

_TYPE_KEYS = {
    "name",
    "summary",
    "exploitation",
    "automatable",
    "human_impact",
    "attack",
    "frameworks",
    "remediation",
    "references",
    "checks",
}
_TYPE_REQUIRED = _TYPE_KEYS - {"attack", "frameworks", "checks"}
_CHECK_KEYS = {"name", "exploitation", "automatable", "human_impact", "attack"}
_CHECK_REQUIRED = _CHECK_KEYS - {"attack"}


@dataclass(frozen=True)
class ChangeType:
    id: str
    name: str
    summary: str
    exploitation: str
    exploitation_evidence: tuple[str, ...]
    automatable: bool
    human_impact: str
    remediation: tuple[Step, ...]
    references: tuple[Reference, ...]
    techniques: tuple[str, ...] = ()
    mitigations: tuple[str, ...] = ()
    csf: tuple[str, ...] = ()
    cis: tuple[int, ...] = ()
    check: str = ""  # set on a type specialised for one posture check
    checks: dict[str, dict[str, Any]] = field(default_factory=dict, compare=False)

    # What the prioritisation model and the finding pages read from a fingerprint.
    category = "surface-change"
    pack = "surface-change"
    cves: tuple = ()
    protected = False
    is_change = True

    @property
    def key(self) -> str:
        return PREFIX + self.id + (f":{self.check}" if self.check else "")

    @property
    def recorded(self) -> bool:
        """True when no scan or retest can confirm the finding."""
        return self.id in RECORDED

    @property
    def technique_links(self) -> list[tuple[str, str]]:
        return [(t, f"{ATTACK_SITE}/techniques/{t.replace('.', '/')}/") for t in self.techniques]

    @property
    def mitigation_links(self) -> list[tuple[str, str]]:
        return [(m, f"{ATTACK_SITE}/mitigations/{m}/") for m in self.mitigations]

    def for_check(self, check_id: str) -> ChangeType:
        """This type with the inputs, name and ATT&CK mapping of one posture check."""
        return replace(self, check=check_id, checks={}, **self.checks[check_id])

    def steps(self, **values: Any) -> list[Step]:
        """The plan, with the placeholders filled from the change."""
        return [Step(fill(s.title, values), fill(s.detail, values)) for s in self.remediation]


def fill(text: str, values: dict[str, Any]) -> str:
    """Replace ``{name}``-style placeholders. Only plain substitution: no format language."""
    return _PLACEHOLDER.sub(lambda match: str(values.get(match.group(1), "")), text)


# --- Validation ------------------------------------------------------------------------------


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SchemaError(message)


def _text(value: Any, name: str) -> str:
    _require(isinstance(value, str) and value.strip(), f"{name} must be text")
    return " ".join(value.split())


def _placeholders_ok(text: str, name: str) -> str:
    unknown = set(_PLACEHOLDER.findall(text)) - PLACEHOLDERS
    _require(not unknown, f"{name}: unknown placeholders {sorted(unknown)}")
    return text


def _inputs(entry: dict, name: str) -> dict[str, Any]:
    exploitation = entry["exploitation"]
    _require(isinstance(exploitation, dict), f"{name}: exploitation must be a mapping")
    _require(set(exploitation) == {"level", "evidence"}, f"{name}: exploitation: level/evidence")
    level = exploitation["level"]
    _require(level in EXPLOITATION, f"{name}: exploitation.level must be one of {EXPLOITATION}")
    evidence = exploitation["evidence"]
    _require(isinstance(evidence, list), f"{name}: exploitation.evidence must be a list")
    _require(
        all(isinstance(ref, str) and RESEARCH_REF.match(ref) for ref in evidence),
        f"{name}: evidence must cite R<n>.<n>",
    )
    _require(
        level == "none" or evidence, f"{name}: public or active exploitation must cite evidence"
    )
    _require(isinstance(entry["automatable"], bool), f"{name}: automatable must be true or false")
    _require(entry["human_impact"] in IMPACT, f"{name}: human_impact must be one of {IMPACT}")
    return {
        "exploitation": level,
        "exploitation_evidence": tuple(evidence),
        "automatable": entry["automatable"],
        "human_impact": entry["human_impact"],
    }


def _attack(entry: dict, name: str) -> dict[str, tuple[str, ...]]:
    if "attack" not in entry:
        return {}
    attack = entry["attack"]
    _require(
        isinstance(attack, dict) and set(attack) == {"techniques", "mitigations"},
        f"{name}: attack needs techniques and mitigations",
    )
    techniques, mitigations = attack["techniques"], attack["mitigations"]
    _require(
        isinstance(techniques, list)
        and isinstance(mitigations, list)
        and techniques
        and mitigations,
        f"{name}: attack mappings must be non-empty lists",
    )
    _require(
        all(isinstance(t, str) and TECHNIQUE_ID.match(t) for t in techniques),
        f"{name}: malformed ATT&CK technique ID",
    )
    _require(not set(techniques) & LEGACY_TECHNIQUES, f"{name}: legacy ATT&CK technique ID used")
    _require(
        all(isinstance(m, str) and MITIGATION_ID.match(m) for m in mitigations),
        f"{name}: malformed ATT&CK mitigation ID",
    )
    return {"techniques": tuple(techniques), "mitigations": tuple(mitigations)}


def _frameworks(entry: dict, name: str) -> dict[str, tuple]:
    if "frameworks" not in entry:
        return {}
    frameworks = entry["frameworks"]
    _require(
        isinstance(frameworks, dict) and set(frameworks) == {"csf", "cis"},
        f"{name}: frameworks needs csf and cis",
    )
    csf, cis = frameworks["csf"], frameworks["cis"]
    _require(
        isinstance(csf, list) and all(isinstance(c, str) and CSF_CODE.match(c) for c in csf),
        f"{name}: frameworks.csf must list NIST CSF 2.0 subcategories",
    )
    _require(
        isinstance(cis, list)
        and all(isinstance(n, int) and not isinstance(n, bool) and 1 <= n <= 18 for n in cis),
        f"{name}: frameworks.cis must list CIS Controls v8 numbers (1 to 18)",
    )
    return {"csf": tuple(csf), "cis": tuple(cis)}


def _steps(value: Any, name: str) -> tuple[Step, ...]:
    _require(isinstance(value, list) and len(value) >= 3, f"{name}: remediation needs 3 steps")
    steps = []
    for step in value:
        _require(
            isinstance(step, dict) and set(step) == {"title", "detail"},
            f"{name}: each step needs title and detail",
        )
        title = _placeholders_ok(_text(step["title"], f"{name} step title"), name)
        detail = _placeholders_ok(_text(step["detail"], f"{name} step detail"), name)
        steps.append(Step(title, detail))
    return tuple(steps)


def _references(value: Any, name: str) -> tuple[Reference, ...]:
    _require(isinstance(value, list) and value, f"{name}: at least one reference is required")
    references = []
    for ref in value:
        _require(isinstance(ref, dict) and set(ref) == {"title", "url"}, f"{name}: title/url")
        _require(str(ref["url"]).startswith("https://"), f"{name}: reference URLs must use https")
        references.append(Reference(_text(ref["title"], f"{name} reference"), ref["url"]))
    return tuple(references)


def _check_overrides(value: Any, name: str) -> dict[str, dict[str, Any]]:
    _require(isinstance(value, dict) and value, f"{name}: checks must be a mapping")
    overrides = {}
    for check_id, entry in value.items():
        label = f"{name}.{check_id}"
        _require(isinstance(check_id, str) and CHECK_ID.match(check_id), f"{label}: bad check id")
        _require(isinstance(entry, dict), f"{label} must be a mapping")
        _require(
            not set(entry) - _CHECK_KEYS,
            f"{label}: unknown keys {sorted(set(entry) - _CHECK_KEYS)}",
        )
        _require(
            not _CHECK_REQUIRED - set(entry),
            f"{label}: missing {sorted(_CHECK_REQUIRED - set(entry))}",
        )
        overrides[check_id] = {
            "name": _text(entry["name"], f"{label} name"),
            **_inputs(entry, label),
            **_attack(entry, label),
        }
    return overrides


def _parse_type(type_id: str, entry: Any) -> ChangeType:
    _require(isinstance(entry, dict), f"{type_id} must be a mapping")
    unknown = set(entry) - _TYPE_KEYS
    _require(not unknown, f"{type_id}: unknown keys {sorted(unknown)}")
    missing = _TYPE_REQUIRED - set(entry)
    _require(not missing, f"{type_id}: missing keys {sorted(missing)}")
    _require(
        "checks" not in entry or type_id == "check-regressed",
        f"{type_id}: only check-regressed has per-check inputs",
    )
    _require(
        type_id != "check-regressed" or "checks" in entry,
        "check-regressed needs per-check inputs",
    )
    return ChangeType(
        id=type_id,
        name=_text(entry["name"], f"{type_id} name"),
        summary=_text(entry["summary"], f"{type_id} summary"),
        remediation=_steps(entry["remediation"], type_id),
        references=_references(entry["references"], type_id),
        checks=_check_overrides(entry["checks"], type_id) if "checks" in entry else {},
        **_inputs(entry, type_id),
        **_attack(entry, type_id),
        **_frameworks(entry, type_id),
    )


def parse_changes(data: Any) -> dict[str, ChangeType]:
    _require(isinstance(data, dict), "the change file must be a mapping")
    _require(set(data) == {"version", "changes"}, "the change file has version and changes only")
    _require(data["version"] == VERSION, f"unsupported change file version {data['version']!r}")
    changes = data["changes"]
    _require(isinstance(changes, dict), "changes must be a mapping")
    _require(
        set(changes) == set(TYPES),
        f"changes must define exactly {sorted(TYPES)}, found {sorted(changes)}",
    )
    return {type_id: _parse_type(type_id, changes[type_id]) for type_id in TYPES}


def load_changes(path: Path = CHANGES_FILE) -> dict[str, ChangeType]:
    with path.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    try:
        return parse_changes(data)
    except SchemaError as exc:
        raise SchemaError(f"{path.name}: {exc}") from None


@lru_cache(maxsize=1)
def get_change_types() -> dict[str, ChangeType]:
    return load_changes()


def key_for(type_id: str, check_id: str = "") -> str:
    """The finding key of a change: its type, then the posture check or the subject's id."""
    return PREFIX + type_id + (f":{check_id}" if check_id else "")


def is_recorded(key: str) -> bool:
    """True for the key of a finding that no retest can confirm (ADR 0018, ADR 0031)."""
    return bool(how_it_closes(key))


def how_it_closes(key: str) -> str:
    """What closes a finding that no retest can confirm, or "" for any other finding."""
    if not key.startswith(PREFIX):
        return ""
    return RECORDED.get(key[len(PREFIX) :].partition(":")[0], "")


def resolve(key: str) -> ChangeType | None:
    """The change type a finding key refers to, specialised for its posture check if it has one."""
    if not key.startswith(PREFIX):
        return None
    type_id, _, check_id = key[len(PREFIX) :].partition(":")
    change_type = get_change_types().get(type_id)
    if change_type is None:
        return None
    if check_id and type_id in PER_SUBJECT:
        return change_type if check_id.isdigit() else None
    if check_id:
        return change_type.for_check(check_id) if check_id in change_type.checks else None
    return change_type
