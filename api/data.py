"""What a program reads, and in which words (ADR 0029).

The reader may be a language model, which can take any text for an order. So there are three kinds
of text, and they never share a field:

* ours, from the knowledge base and the scoring rules: ordinary fields;
* read on the internet, such as a product's name or a DNS record: only inside ``from_outside``;
* typed by people of the organization: only inside ``typed_by_people``, and only if whoever made
  the pass allowed it.

What a system says about itself when someone connects (its banner) is never here.
"""

from __future__ import annotations

import re

from django.utils import timezone

from inventory.importers import clean_text
from inventory.models import Asset, visible
from knowledge.changes import key_for
from knowledge.products import identify
from knowledge.registry import definition
from monitoring import services as monitoring
from remediation import prioritization
from remediation.models import Finding
from remediation.views import deadline_counts, visible_findings
from reports import services as reports

LIMITS = (
    "This is what the platform saw from outside, on systems the organization proved are its own. "
    "What was not looked at is not here, and that does not mean it is fine."
)
# A name without spaces can hold no sentence. Any other name stays on the platform.
_NAME = re.compile(r"[A-Za-z0-9.:/_\-\[\]@*+]{1,253}")
_MARKUP = re.compile(r"[<>\[\]`]")
# A plan of a change has names read on the internet in it. Programs get it with these words.
_BLANKS = {
    "name": "the name of this problem",
    "before": "the value it had before",
    "after": "the value it has now",
    "date": "the date of this problem",
    "fix": "Run the posture checks to see what to fix.",
}


def foreign(value, limit: int = 300) -> str:
    """Text we did not write: one line, no invisible characters, no links or pictures."""
    if isinstance(value, (list, tuple)):
        value = ", ".join(str(item) for item in value)
    return clean_text(_MARKUP.sub(" ", str(value or "")), limit)


def name_of(value: str) -> str | None:
    return value if _NAME.fullmatch(value or "") else None


def _without_tripwires(found):
    """Where a tripwire is hidden is for people: a program that knows could tell it."""
    return found.exclude(fingerprint_id__startswith=key_for("tripwire-touched"))


def _iso(value) -> str | None:
    return value.isoformat() if value else None


def summary(organization) -> dict:
    current, late = reports.score(organization), deadline_counts(organization)
    photo = monitoring.latest(organization)
    return {
        "organization": foreign(organization.name),
        "asked_at": _iso(timezone.now()),
        "score": current["score"],
        "score_parts": current["parts"],  # a part nobody measured yet is null
        "open_problems": current["open_findings"],
        "late": late["overdue"],
        "due_soon": late["due_soon"],
        "last_look_from_outside": _iso(photo.taken_at) if photo else None,
        "proven_scopes": organization.scopes.active().count(),
        "limits": LIMITS,
    }


def finding_item(finding: Finding) -> dict:
    row, entry = reports.finding_row(finding), definition(finding.fingerprint_id)
    same = ("id", "priority", "status", "first_seen")
    return {
        **{key: row[key] for key in same},
        # The knowledge base's own name: the title on the page may hold text that a person typed or
        # that came in a file.
        "title": entry.name if entry else "",
        "service": name_of(row["service"]),
        "asset": name_of(row["asset"]),
        "cves": [cve["id"] for cve in finding.cves or []],
        "why": (finding.decision or {}).get("rule", ""),
        "due_at": _iso(finding.due_at),
        "late": bool(finding.is_active and finding.due_at and finding.due_at <= timezone.now()),
        "resolved_at": row["resolved_at"] or None,
        "verified_fixed_at": row["verified_fixed_at"] or None,
    }


def _steps(finding: Finding, entry) -> list[dict]:
    """The plan in the knowledge base's own words, with what is already done."""
    if entry is None:
        return []
    is_change = getattr(entry, "is_change", False)
    plan = entry.steps(**_BLANKS) if is_change else entry.remediation
    done = set(finding.steps.filter(done=True).values_list("order", flat=True))
    return [
        {"title": step.title, "detail": step.detail, "done": number in done}
        for number, step in enumerate(plan, start=1)
    ]


def _typed(finding: Finding) -> dict:
    accepted = finding.acceptances.order_by("-requested_at").first()
    return {
        "title": foreign(finding.title),
        "note": foreign(finding.status_note, 1000),
        "why_the_risk_is_accepted": foreign(accepted.reason, 1000) if accepted else "",
        "signs_of_an_intrusion": foreign((finding.triage or {}).get("note"), 1000),
        "who_can_reach_it": foreign(finding.asset.exposure_control, 1000),
    }


def finding_detail(finding: Finding, *, typed_text: bool) -> dict:
    entry, decision = definition(finding.fingerprint_id), finding.decision or {}
    asset, change = finding.asset, finding.change or {}
    listed = finding_item(finding)
    row = reports.finding_row(finding)
    return {
        **listed,
        "what_it_is": entry.summary if entry else "",
        "why_this_priority": {
            "rule": decision.get("rule", ""),
            "score": finding.score,
            "maximum": sum(prioritization.MAXIMUM.values()),
            "inputs": [
                {key: line[key] for key in ("name", "value", "points", "maximum", "reason")}
                for line in prioritization.breakdown(decision)
            ],
            "together_with_others": [
                {
                    "name": chain.get("name", ""),
                    "explanation": foreign(chain.get("explanation"), 600),
                    "raised_it": bool(chain.get("raised")),
                }
                for chain in decision.get("combinations") or []
            ],
        },
        "known_flaws": [
            {
                "id": cve["id"],
                "attackers_use_it": bool(cve.get("kev") or cve.get("active")),
                "chance_in_30_days": cve.get("epss"),
                "surely_applies": bool(cve.get("own")),
            }
            for cve in finding.cves or []
        ],
        "how_to_fix": _steps(finding, entry),
        "times_it_came_back": finding.reopened_count,
        "controls": {key: value for key, value in row.items() if value and key not in listed},
        "from_outside": {
            "maker": "" if asset.identity_by_owner else foreign(asset.vendor),
            "product": "" if asset.identity_by_owner else foreign(asset.product),
            "version": "" if asset.identity_by_owner else foreign(asset.version, 80),
            "before": foreign(change.get("before")),
            "after": foreign(change.get("after")),
        },
        "typed_by_people": _typed(finding) if typed_text else None,
    }


def findings(organization, *, status: str, priority: str | None):
    from remediation.services import ranked

    found = _without_tripwires(visible_findings(organization))
    wanted = Finding.ACTIVE_STATUSES if status == "active" else (status,)
    found = found.filter(status__in=wanted)
    return ranked(found.filter(priority=priority) if priority else found)


def finding(organization, finding_id: int) -> Finding | None:
    return _without_tripwires(visible_findings(organization)).filter(pk=finding_id).first()


def assets(organization, *, kind: str | None):
    """Without the traps for attackers: a list of them would be worth stealing."""
    found = Asset.objects.filter(visible(), organization=organization, is_decoy=False)
    return (found.filter(kind=kind) if kind else found).order_by("pk")


def asset_item(asset: Asset, *, typed_text: bool) -> dict:
    entry = definition(asset.fingerprint_id) if asset.fingerprint_id else None
    product = identify(asset.vendor, asset.product)
    described = {
        "maker": foreign(asset.vendor),
        "product": foreign(asset.product),
        "version": foreign(asset.version, 80),
    }
    nothing = dict.fromkeys(described, "")
    by_owner = asset.identity_by_owner
    return {
        "id": asset.pk,
        "kind": asset.kind,
        "name": name_of(asset.endpoint),
        "status": asset.status,
        "service": entry.name if entry else None,
        "known_product": product.label if product else None,
        "matters": asset.criticality,
        "support_ends": _iso(asset.support_ends),
        "first_seen": _iso(asset.first_seen),
        "last_seen": _iso(asset.last_seen),
        "from_outside": nothing if by_owner else described,
        "typed_by_people": (described if by_owner else nothing) if typed_text else None,
    }


def changes(organization, *, days: int) -> dict:
    found = monitoring.changes_since(organization, days=days)
    since, latest = found["since"], found["latest"]
    return {
        # Null: there is no such photo, so "no changes" would say nothing.
        "from": _iso(since.taken_at) if since else None,
        "to": _iso(latest.taken_at) if latest else None,
        "changes": [
            {
                "kind": change.kind,
                "label": change.label,
                "name": name_of(change.subject),
                "check": change.check or None,
                "important": change.important,
                "date": change.date or None,
                "problem_id": change.finding.pk if change.finding else None,
                "what_to_do": foreign(change.first_fix, 600),
                "from_outside": {
                    "before": foreign(change.before),
                    "after": foreign(change.after),
                    "result": foreign(change.summary),
                },
            }
            for change in found["changes"]
        ],
    }
