"""How often the drafts of a model are refused by the checks (ADR 0013, research R35).

Every entry of the knowledge base becomes one made-up finding on example names and addresses: the
same cases for every model, and never a real organization's data. A person runs this by hand, with
the built-in rules or with a model on this computer. The hosted provider is left out on purpose:
hundreds of questions there would cost money.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from knowledge.changes import PREFIX, TYPES, resolve
from knowledge.registry import get_knowledge_base
from remediation import prioritization

from . import checks, context, providers
from .models import Provider

VALUES = {
    "name": "example.com",
    "before": "ns1.example.net",
    "after": "ns1.example.org",
    "date": "2026-12-01",
    "fix": "Publish the record again.",
}
PROVIDERS = (Provider.OFFLINE, Provider.LOCAL)

Ask = Callable[[context.Context], tuple[dict, str]]


@dataclass
class Result:
    """What came of asking about every case, ``repeat`` times each."""

    asked: int = 0
    refused: int = 0
    no_answer: Counter = field(default_factory=Counter)
    failed: Counter = field(default_factory=Counter)
    always: int = 0  # cases whose every answer was refused
    models: set[str] = field(default_factory=set)
    details: list[dict] = field(default_factory=list)

    @property
    def answered(self) -> int:
        return self.asked - sum(self.no_answer.values())

    def as_dict(self) -> dict:
        low, high = interval(self.refused, self.answered)
        return {
            "models": sorted(self.models),
            "asked": self.asked,
            "no_answer": dict(self.no_answer),
            "answered": self.answered,
            "refused": self.refused,
            "refused_share_95": [round(low, 4), round(high, 4)],
            "failed_checks": dict(self.failed),
            "cases_always_refused": self.always,
            "details": self.details,
        }


def cases() -> Iterator[tuple[str, object]]:
    for fingerprint in get_knowledge_base().all():
        yield fingerprint.id, fingerprint
    for type_id in TYPES:
        change_type = resolve(PREFIX + type_id)
        yield type_id, change_type
        for check_id in change_type.checks:
            yield f"{type_id}:{check_id}", change_type.for_check(check_id)


def sources_for(entry) -> context.Context:
    if getattr(entry, "is_change", False):
        steps = [(step.title, step.detail) for step in entry.steps(**VALUES)]
        asset = context.Detected(endpoint="example.com", kind="domain")
        change = {"text": "It changed on example.com.", "detected_at": "2026-12-01T00:00:00Z"}
        cves, actions = [], {}
    else:
        steps = [(step.title, step.detail) for step in entry.remediation]
        port = entry.ports[0] if entry.ports else 443
        transport = entry.transports[0]
        asset = context.Detected(
            endpoint=f"192.0.2.10:{port}/{transport}",
            address="192.0.2.10",
            port=port,
            transport=transport,
            protocol=(entry.protocols or ("",))[0],
            product=(entry.products or ("",))[0],
            version="1.0",
        )
        change = {}
        cves = [
            {"id": cve.id, "kev": index == 0, "epss": 0.5} for index, cve in enumerate(entry.cves)
        ]
        actions = {cves[0]["id"]: "Apply mitigations per vendor instructions."} if cves else {}
    decision = prioritization.decide(
        exploitation=entry.exploitation,
        exposure="open",
        automatable=entry.automatable,
        human_impact=entry.human_impact,
        reasons=("Evidence.", "Reachable from the internet.", "Automatable.", "Impact."),
    ).as_dict()
    return context.compose(
        title=entry.name,
        priority=decision["priority"],
        score=decision["score"],
        entry=entry,
        steps=steps,
        asset=asset,
        decision=decision,
        change=change,
        cves=cves,
        kev_actions=actions,
    )


def judge(answer: dict, built: context.Context) -> list[checks.Check]:
    return checks.run(
        answer,
        sources=[source.as_dict() for source in built.sources],
        steps=built.steps,
        references=built.references,
    )


def interval(refused: int, answered: int) -> tuple[float, float]:
    """The share refused, as a 95 % Wilson interval: a few cases never look like a sure number."""
    if not answered:
        return 0.0, 1.0
    z = 1.96
    share, divisor = refused / answered, 1 + z * z / answered
    centre = share + z * z / (2 * answered)
    margin = z * math.sqrt(share * (1 - share) / answered + z * z / (4 * answered**2))
    return max(0.0, (centre - margin) / divisor), min(1.0, (centre + margin) / divisor)


def asker(provider: str) -> Ask:
    if provider == Provider.OFFLINE:
        return lambda built: (providers.offline(built), "built-in rules")
    if provider == Provider.LOCAL:
        return lambda built: providers.local(
            providers.SYSTEM_PROMPT,
            providers.user_message(built.title, built.priority_label, built.sources),
        )
    raise ValueError(f"{provider} is not measured: it could cost money")


def run(
    ask: Ask, *, repeat: int = 1, limit: int | None = None, on_case=lambda name: None
) -> Result:
    result = Result()
    for name, entry in list(cases())[:limit]:
        on_case(name)
        built, refused = sources_for(entry), 0
        for _ in range(repeat):
            result.asked += 1
            try:
                answer, model = ask(built)
            except providers.ProviderError as exc:
                result.no_answer[str(exc)] += 1
                continue
            result.models.add(model)
            wrong = [check for check in judge(answer, built) if not check.passed]
            result.failed.update(check.id for check in wrong)
            if wrong:
                refused += 1
                result.details += [
                    {"case": name, "check": check.id, "detail": check.detail} for check in wrong
                ]
        result.refused += refused
        result.always += refused == repeat
    return result
