"""Exposure chains: combination rules that raise a priority, as versioned data (ADR 0003).

The rules live in ``combinations.yaml`` next to the fingerprints, so they are reviewed as data
and never hard-coded. This module only loads and validates them; ``remediation.combinations``
applies them to an organization's open findings.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .schema import AUTHENTICATION, PACKS, RESEARCH_REF, SchemaError

COMBINATIONS_FILE = Path(__file__).resolve().parent / "combinations.yaml"
VERSION = 1
SCOPES = ("service", "host")
PRIORITIES = ("monitor", "planned", "urgent", "immediate")  # lowest first
RULE_ID = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
PLACEHOLDERS = frozenset({"host"})
_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")
_RULE_KEYS = {"id", "name", "scope", "when", "raise", "explanation", "evidence"}
_CONDITION_KEYS = {
    "fingerprint",
    "pack",
    "authentication",
    "kev",
    "ransomware",
    "public",
    "mail",
    "address",
    "new_certificate",
    "enforced",
    "writable",
    "critical_port",
    "reachable",
    "no_alert",
    "tool_serious",
}
# Facts about a look-alike domain (ADR 0010), about a domain's DMARC policy (ADR 0012) and about
# what a cloud account exposes (ADR 0014), or how serious another tool calls it (ADR 0026); false
# for every other finding.
SIGNALS = (
    "mail",
    "address",
    "new_certificate",
    "enforced",
    "writable",
    "critical_port",
    "reachable",
    "no_alert",
    "tool_serious",
)


@dataclass(frozen=True)
class Condition:
    fingerprint: tuple[str, ...] = ()
    pack: tuple[str, ...] = ()
    authentication: tuple[str, ...] = ()
    kev: bool | None = None
    ransomware: bool | None = None
    public: bool | None = None
    mail: bool | None = None
    address: bool | None = None
    new_certificate: bool | None = None
    enforced: bool | None = None
    writable: bool | None = None
    critical_port: bool | None = None
    reachable: bool | None = None
    no_alert: bool | None = None
    tool_serious: bool | None = None

    def matches(self, facts: dict[str, Any]) -> bool:
        """``facts``: fingerprint, pack, authentication, kev, public and the signals of one
        finding."""
        if self.fingerprint and facts.get("fingerprint") not in self.fingerprint:
            return False
        if self.pack and facts.get("pack") not in self.pack:
            return False
        if self.authentication and facts.get("authentication") not in self.authentication:
            return False
        if self.kev is not None and bool(facts.get("kev")) != self.kev:
            return False
        for key in ("ransomware", *SIGNALS):
            wanted = getattr(self, key)
            if wanted is not None and bool(facts.get(key)) != wanted:
                return False
        return self.public is None or bool(facts.get("public")) == self.public


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    scope: str
    when: tuple[Condition, ...]
    explanation: str
    evidence: tuple[str, ...]
    to: str = ""  # a minimum priority
    by: int = 0  # levels to raise

    def result(self, priority: str) -> str:
        """The priority a finding gets from this rule; never lower than ``priority``."""
        current = PRIORITIES.index(priority)
        if self.to:
            return PRIORITIES[max(current, PRIORITIES.index(self.to))]
        return PRIORITIES[min(current + self.by, len(PRIORITIES) - 1)]

    def explain(self, host: str) -> str:
        return _PLACEHOLDER.sub(lambda m: host if m.group(1) == "host" else "", self.explanation)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SchemaError(message)


def _choices(value: Any, allowed: tuple[str, ...] | None, name: str) -> tuple[str, ...]:
    _require(
        isinstance(value, list) and value and all(isinstance(v, str) and v for v in value),
        f"{name} must be a non-empty list of names",
    )
    if allowed is not None:
        _require(set(value) <= set(allowed), f"{name}: values must be among {sorted(allowed)}")
    return tuple(value)


def _condition(data: Any, name: str) -> Condition:
    _require(isinstance(data, dict) and data, f"{name}: a condition must be a non-empty mapping")
    unknown = set(data) - _CONDITION_KEYS
    _require(not unknown, f"{name}: unknown condition keys {sorted(unknown)}")
    for key in ("kev", "ransomware", "public", *SIGNALS):
        _require(key not in data or isinstance(data[key], bool), f"{name}: {key} is true or false")
    return Condition(
        fingerprint=_choices(data["fingerprint"], None, f"{name}.fingerprint")
        if "fingerprint" in data
        else (),
        pack=_choices(data["pack"], PACKS, f"{name}.pack") if "pack" in data else (),
        authentication=_choices(data["authentication"], AUTHENTICATION, f"{name}.authentication")
        if "authentication" in data
        else (),
        kev=data.get("kev"),
        ransomware=data.get("ransomware"),
        public=data.get("public"),
        **{key: data.get(key) for key in SIGNALS},
    )


def _rule(data: Any, index: int) -> Rule:
    _require(isinstance(data, dict), f"rule {index} must be a mapping")
    name = str(data.get("id", f"rule {index}"))
    unknown = set(data) - _RULE_KEYS
    _require(not unknown, f"{name}: unknown keys {sorted(unknown)}")
    missing = _RULE_KEYS - set(data)
    _require(not missing, f"{name}: missing keys {sorted(missing)}")
    _require(isinstance(data["id"], str) and RULE_ID.match(data["id"]), "rule ids are kebab-case")
    _require(isinstance(data["name"], str) and data["name"].strip(), f"{name}: name is text")
    _require(data["scope"] in SCOPES, f"{name}: scope must be one of {SCOPES}")
    when = data["when"]
    _require(isinstance(when, list) and when, f"{name}: when needs at least one condition")
    _require(
        data["scope"] == "host" or len(when) == 1,
        f"{name}: a service rule has exactly one condition",
    )
    raise_ = data["raise"]
    _require(
        isinstance(raise_, dict) and len(raise_) == 1 and set(raise_) <= {"to", "by"},
        f"{name}: raise has either to or by",
    )
    to, by = raise_.get("to", ""), raise_.get("by", 0)
    _require(not to or to in PRIORITIES, f"{name}: raise.to must be one of {PRIORITIES}")
    _require(
        "by" not in raise_ or (isinstance(by, int) and not isinstance(by, bool) and 1 <= by <= 3),
        f"{name}: raise.by is 1, 2 or 3",
    )
    explanation = data["explanation"]
    _require(isinstance(explanation, str) and explanation.strip(), f"{name}: explanation is text")
    unknown_marks = set(_PLACEHOLDER.findall(explanation)) - PLACEHOLDERS
    _require(not unknown_marks, f"{name}: unknown placeholders {sorted(unknown_marks)}")
    evidence = data["evidence"]
    _require(
        isinstance(evidence, list)
        and evidence
        and all(isinstance(r, str) and RESEARCH_REF.match(r) for r in evidence),
        f"{name}: evidence must cite R<n>.<n>",
    )
    return Rule(
        id=data["id"],
        name=" ".join(data["name"].split()),
        scope=data["scope"],
        when=tuple(_condition(c, f"{name}.when[{i}]") for i, c in enumerate(when)),
        explanation=" ".join(explanation.split()),
        evidence=tuple(evidence),
        to=to,
        by=by,
    )


def parse_rules(data: Any) -> tuple[Rule, ...]:
    _require(isinstance(data, dict) and set(data) == {"version", "rules"}, "version and rules only")
    _require(data["version"] == VERSION, f"unsupported rules version {data['version']!r}")
    _require(isinstance(data["rules"], list), "rules must be a list")
    rules = tuple(_rule(rule, index) for index, rule in enumerate(data["rules"]))
    ids = [rule.id for rule in rules]
    _require(len(ids) == len(set(ids)), "duplicate rule ids")
    return rules


def load_rules(path: Path = COMBINATIONS_FILE) -> tuple[Rule, ...]:
    with path.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    try:
        return parse_rules(data)
    except SchemaError as exc:
        raise SchemaError(f"{path.name}: {exc}") from None


@lru_cache(maxsize=1)
def get_rules() -> tuple[Rule, ...]:
    return load_rules()
