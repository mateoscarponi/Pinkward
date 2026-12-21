"""Compliance frameworks beyond NIST CSF 2.0 and CIS Controls v8 (ADR 0016).

HIPAA Security Rule, PCI DSS, SOC 2 (common criteria), ISO/IEC 27001:2022 Annex A, NIS2 Article
21(2), CISA's performance goals and UK Cyber Essentials each have one file in ``compliance/``,
reviewed as data like the rest of the knowledge base. A file names the framework, its edition and
source, and the controls the platform's evidence speaks to: each with the framework's own
identifier, a title in our own words (never the framework's text) and the kinds of evidence that
count for or against it. Every kind of evidence is either used or listed
as unmapped, with a reason, so a new check or change type cannot be forgotten in one framework.

The platform never says a control is met: a control has open problems, is supported by fixes and
passed checks, or has no evidence yet.
"""

from __future__ import annotations

import datetime
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .schema import SchemaError

COMPLIANCE_DIR = Path(__file__).resolve().parent / "compliance"
VERSION = 1

# The frameworks, in the order the report shows them, with the shape of their identifiers.
IDENTIFIERS = {
    # A section of 45 CFR 164.308 to 164.316, down to its implementation specification.
    "hipaa": re.compile(
        r"^164\.3(08|10|12|14|16)\([a-z]\)(\(\d\))?(\((i|ii|iii|iv|v)\))?(\([A-Z]\))?$"
    ),
    # A requirement of principal requirements 1 to 12, down to four levels.
    "pci-dss": re.compile(r"^([1-9]|1[0-2])(\.\d{1,2}){1,3}$"),
    # One of the 33 common criteria.
    "soc2": re.compile(
        r"^CC(1\.[1-5]|2\.[1-3]|3\.[1-4]|4\.[12]|5\.[1-3]|6\.[1-8]|7\.[1-5]|8\.1|9\.[12])$"
    ),
    # One of the 93 Annex A controls: 5.1 to 5.37, 6.1 to 6.8, 7.1 to 7.14 and 8.1 to 8.34.
    "iso-27001": re.compile(
        r"^A\.(5\.([1-9]|[12]\d|3[0-7])|6\.[1-8]|7\.([1-9]|1[0-4])|8\.([1-9]|[12]\d|3[0-4]))$"
    ),
    # One of the ten points of Article 21(2).
    "nis2": re.compile(r"^21\(2\)\([a-j]\)$"),
    # One of the 34 goals of version 2.0.
    "cisa-cpg": re.compile(r"^(1\.[A-E]|2\.[A-E]|3\.[A-S]|4\.[AB]|5\.[AB]|6\.A)$"),
    # One of the five themes of section E: the document does not number its requirements.
    "cyber-essentials": re.compile(r"^E\.[1-5]$"),
}

# The kinds of evidence the platform holds, in plain words. Posture checks and surface-change
# types are added from their own definitions (see ``evidence_kinds``).
BASE_EVIDENCE = {
    "inventory": "the systems the organization proved it controls",
    "service": "a service open to the internet",
    "access-service": (
        "a way in from the internet: remote access, a web administration page or a cloud console"
    ),
    "data-store": "a database or other data store open to the internet",
    "known-vulnerability": "a service with published vulnerabilities (CVEs)",
    "verified-fix": "a fix that a retest confirmed",
    "drill": "a detection drill: an alarm that went off, or one that stayed silent",
    "rules-of-engagement": "the signed rules for the platform's tests",
    # The vendor register (ADR 0018): what people record, never what the platform saw.
    "vendor-register": "a vendor access in the register, reviewed on time and within its dates",
    "vendor-assurance": "a vendor's security report or certificate on file, within its dates",
    "vendor-agreement": "a signed agreement with a vendor on file",
}
TITLE_LENGTH = (10, 100)
NOTE_LENGTH = 200
ABOUT_LENGTH = 400
_FRAMEWORK_KEYS = {"id", "name", "edition", "owner", "source", "checked", "about"}


def _lower_first(text: str) -> str:
    """``Look-alike domain`` becomes ``look-alike domain``; an acronym such as ``DMARC`` stays."""
    first = text.split(" ", 1)[0]
    if len(first) > 1 and first.isupper():
        return text
    return text[:1].lower() + text[1:]


def evidence_kinds() -> dict[str, str]:
    """Every kind of evidence, with what it is: the base kinds, one per posture check and one per
    surface-change type. A regressed posture check counts as that check, and a type that follows
    the vendor register says so."""
    from posture.checks import CHECKS

    from .changes import PREFIX, REPORTED, TYPES, resolve

    kinds = dict(BASE_EVIDENCE)
    for check_id, check in CHECKS.items():
        kinds[f"check:{check_id}"] = f"the posture check {check.title}"
    for type_id in TYPES:
        if type_id != "check-regressed":
            name = _lower_first(resolve(PREFIX + type_id).name)
            if type_id.startswith("vendor-access-"):
                name = f"the vendor access register shows a {name}"
            elif type_id != REPORTED:
                name = f"a change found by monitoring: {name}"
            kinds[f"change:{type_id}"] = name
    return kinds


@dataclass(frozen=True)
class Control:
    id: str
    title: str
    evidence: tuple[str, ...]
    note: str = ""


@dataclass(frozen=True)
class Framework:
    id: str
    name: str
    edition: str
    owner: str
    source: str
    checked: str
    about: str
    controls: tuple[Control, ...]
    unmapped: tuple[tuple[str, str], ...]

    def controls_for(self, keys) -> list[Control]:
        """The controls that any of the evidence ``keys`` counts for, in the file's order."""
        wanted = set(keys)
        return [control for control in self.controls if wanted.intersection(control.evidence)]


def _text(value, what: str, *, longest: int, shortest: int = 1) -> str:
    if not isinstance(value, str):
        raise SchemaError(f"{what} must be text")
    text = " ".join(value.split())
    if not shortest <= len(text) <= longest:
        raise SchemaError(f"{what} must have {shortest} to {longest} characters")
    return text


def parse(data: Any, *, name: str = "framework") -> Framework:
    """One framework file, validated: its identifiers, titles and evidence."""
    if not isinstance(data, dict):
        raise SchemaError(f"{name} must be a mapping")
    unknown = set(data) - {"version", "framework", "controls", "unmapped"}
    if unknown:
        raise SchemaError(f"{name}: unknown keys {sorted(unknown)}")
    if data.get("version") != VERSION:
        raise SchemaError(f"{name}: version must be {VERSION}")
    head = data.get("framework")
    if not isinstance(head, dict) or set(head) != _FRAMEWORK_KEYS:
        raise SchemaError(f"{name}: framework needs exactly {sorted(_FRAMEWORK_KEYS)}")
    framework_id = head["id"]
    if framework_id not in IDENTIFIERS:
        raise SchemaError(f"{name}: framework id must be one of {sorted(IDENTIFIERS)}")
    source = _text(head["source"], f"{name}: source", longest=300)
    if not source.startswith("https://"):
        raise SchemaError(f"{name}: source must be an https:// address")
    checked = head["checked"]
    if isinstance(checked, datetime.date):
        checked = checked.isoformat()
    try:
        datetime.date.fromisoformat(str(checked))
    except ValueError as exc:
        raise SchemaError(f"{name}: checked must be a date (YYYY-MM-DD)") from exc

    kinds = evidence_kinds()
    raw = data.get("controls")
    if not isinstance(raw, list) or not raw:
        raise SchemaError(f"{name}: controls must be a non-empty list")
    pattern = IDENTIFIERS[framework_id]
    controls, seen, used = [], set(), set()
    for item in raw:
        if not isinstance(item, dict) or set(item) - {"id", "title", "evidence", "note"}:
            raise SchemaError(f"{name}: invalid control {item!r}")
        control_id = item.get("id")
        if not isinstance(control_id, str) or not pattern.match(control_id):
            raise SchemaError(f"{name}: {control_id!r} is not a {framework_id} identifier")
        if control_id in seen:
            raise SchemaError(f"{name}: {control_id} is listed twice")
        seen.add(control_id)
        low, high = TITLE_LENGTH
        title = _text(item.get("title"), f"{name} {control_id}: title", longest=high, shortest=low)
        evidence = item.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            raise SchemaError(f"{name} {control_id}: evidence must be a non-empty list")
        for key in evidence:
            if key not in kinds:
                raise SchemaError(f"{name} {control_id}: unknown evidence {key!r}")
        if len(set(evidence)) != len(evidence):
            raise SchemaError(f"{name} {control_id}: evidence lists a kind twice")
        note = item.get("note", "")
        if note:
            note = _text(note, f"{name} {control_id}: note", longest=NOTE_LENGTH)
        used.update(evidence)
        controls.append(Control(control_id, title, tuple(evidence), note))

    unmapped = data.get("unmapped") or {}
    if not isinstance(unmapped, dict):
        raise SchemaError(f"{name}: unmapped must map evidence to a reason")
    for key, reason in unmapped.items():
        if key not in kinds:
            raise SchemaError(f"{name}: unknown evidence {key!r} in unmapped")
        if key in used:
            raise SchemaError(f"{name}: {key} is both used and unmapped")
        _text(reason, f"{name}: the reason {key} is unmapped", longest=NOTE_LENGTH)
    missing = set(kinds) - used - set(unmapped)
    if missing:
        raise SchemaError(
            f"{name}: map or list as unmapped every kind of evidence: {sorted(missing)}"
        )
    return Framework(
        id=framework_id,
        name=_text(head["name"], f"{name}: name", longest=80),
        edition=_text(head["edition"], f"{name}: edition", longest=120),
        owner=_text(head["owner"], f"{name}: owner", longest=120),
        source=source,
        checked=str(checked),
        about=_text(head["about"], f"{name}: about", longest=ABOUT_LENGTH),
        controls=tuple(controls),
        unmapped=tuple((key, " ".join(str(reason).split())) for key, reason in unmapped.items()),
    )


def load(directory: Path = COMPLIANCE_DIR) -> tuple[Framework, ...]:
    """Every framework file, one per framework, in the report's order."""
    found: dict[str, Framework] = {}
    for path in sorted(directory.glob("*.yaml")):
        with path.open(encoding="utf-8") as handle:
            framework = parse(yaml.safe_load(handle), name=path.name)
        if framework.id in found:
            raise SchemaError(f"{path.name}: {framework.id} has two files")
        found[framework.id] = framework
    missing = set(IDENTIFIERS) - set(found)
    if missing:
        raise SchemaError(f"no file for {sorted(missing)}")
    return tuple(found[framework_id] for framework_id in IDENTIFIERS)


@lru_cache(maxsize=1)
def frameworks() -> tuple[Framework, ...]:
    return load()
