"""Exposure chains: apply the combination rules (``knowledge/combinations.yaml``) to the open
findings of an organization.

Each finding keeps the priority the model gave it on its own (``base_priority``) and the rules
that matched it, with the findings they combined it with. Its priority is the highest result of
those rules, never lower than the base. The rules are re-applied whenever findings change
(imports, reprioritisation, retests, acceptances), always from the base, so a chain that is
broken (one of its findings fixed or accepted) stops raising the others.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict

from knowledge.combinations import PRIORITIES, SIGNALS, get_rules
from knowledge.registry import definition

from . import sla
from .models import Finding
from .prioritization import PRIORITY_RANK


def _public(asset) -> bool:
    """Reachable from the internet: a public address (documentation ranges count where training
    data are allowed, as in discovery)."""
    from inventory.discovery import is_reportable_address

    if not asset.ip:
        return False
    try:
        return is_reportable_address(ipaddress.ip_address(asset.ip))
    except ValueError:
        return False


def facts(finding: Finding) -> dict:
    """What the rules can ask about one finding.

    A change opened per subject (a look-alike domain, ADR 0010) answers with its type's key, so a
    rule names ``change:lookalike-domain`` once for all of them, and with the signals stored with
    the change.
    """
    kind = definition(finding.fingerprint_id)
    signals = (finding.change or {}).get("signals") or {}
    return {
        "fingerprint": kind.key if getattr(kind, "is_change", False) else finding.fingerprint_id,
        "pack": getattr(kind, "pack", ""),
        "authentication": getattr(kind, "authentication", ""),
        "kev": any(cve.get("active", cve.get("kev")) for cve in finding.cves or []),
        "ransomware": any(
            cve.get("ransomware") and cve.get("active", cve.get("kev"))
            for cve in finding.cves or []
        ),
        "public": _public(finding.asset),
        **{key: bool(signals.get(key)) for key in SIGNALS},
    }


def _host(finding: Finding) -> str:
    return finding.asset.hostname or finding.asset.ip or finding.asset.identifier


def matches(findings: list[Finding]) -> dict[int, list[tuple]]:
    """For each finding: the rules that matched it, with the findings of each match."""
    known = {finding.pk: facts(finding) for finding in findings}
    hosts: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        if finding.asset.is_service and finding.asset.ip:
            hosts[finding.asset.ip].append(finding)
    found: dict[int, list[tuple]] = defaultdict(list)
    for rule in get_rules():
        if rule.scope == "service":
            for finding in findings:
                if rule.when[0].matches(known[finding.pk]):
                    found[finding.pk].append((rule, [finding]))
            continue
        for group in hosts.values():
            per_condition = [
                [f for f in group if condition.matches(known[f.pk])] for condition in rule.when
            ]
            if not all(per_condition):
                continue
            unique = {f.pk: f for part in per_condition for f in part}
            participants = sorted(unique.values(), key=lambda f: f.pk)
            for finding in participants:
                found[finding.pk].append((rule, participants))
    return found


def apply(organization) -> int:
    """Re-apply every rule to the organization's open findings. Returns how many changed."""
    findings = list(
        Finding.objects.filter(
            organization=organization, status__in=Finding.ACTIVE_STATUSES
        ).select_related("asset", "organization")
    )
    found = matches(findings)
    targets = sla.targets_for(organization)
    changed = 0
    for finding in findings:
        decision = dict(finding.decision or {})
        base = decision.get("base_priority") or decision.get("priority") or finding.priority
        final, applied = base, []
        for rule, participants in found.get(finding.pk, []):
            result = rule.result(base)
            applied.append(
                {
                    "rule": rule.id,
                    "name": rule.name,
                    "explanation": rule.explain(_host(finding)),
                    "from": base,
                    "to": result,
                    "raised": result != base,
                    "with": [
                        {"id": p.pk, "title": p.title, "endpoint": p.asset.endpoint}
                        for p in participants
                        if p.pk != finding.pk
                    ],
                    "evidence": list(rule.evidence),
                }
            )
            if PRIORITIES.index(result) > PRIORITIES.index(final):
                final = result
        updated = {**decision, "base_priority": base, "priority": final, "combinations": applied}
        if updated == finding.decision and finding.priority == final:
            continue
        finding.decision = updated
        finding.priority = final
        finding.priority_rank = PRIORITY_RANK[final]
        sla.refresh(finding, targets)
        finding.save(
            update_fields=[
                "decision",
                "priority",
                "priority_rank",
                "due_at",
                "overdue_since",
                "updated_at",
            ]
        )
        changed += 1
    return changed
