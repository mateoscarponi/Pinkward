"""Transparent prioritisation model (ADR 0003).

An original additive model informed by the SSVC decision points: exploitation evidence,
exposure, automatability and human impact. It is deliberately simple, monotonic and fully
explainable; it is not an implementation of SSVC.
"""

from __future__ import annotations

from dataclasses import dataclass

EXPLOITATION_POINTS = {"none": 0, "public": 1, "active": 2}
EXPOSURE_POINTS = {"controlled": 0, "open": 1}
IMPACT_LEVELS = ("low", "medium", "high", "very_high")
IMPACT_POINTS = {level: points for points, level in enumerate(IMPACT_LEVELS)}
PRIORITY_RANK = {"immediate": 4, "urgent": 3, "planned": 2, "monitor": 1}
# Response windows reuse the 3/14/60-day buckets of CISA BOD 26-04 timelines (research R4.4).
RESPONSE_DAYS = {"immediate": 3, "urgent": 14, "planned": 60, "monitor": None}

# Categories whose consequences grow in sectors where people or the environment can be harmed.
SECTOR_SENSITIVE_CATEGORIES = frozenset({"industrial-and-building", "medical", "remote-access"})
CRITICALITY_IMPACT = {"low": "low", "medium": "medium", "high": "high", "safety": "very_high"}

EXPLOITATION_REASON = {
    "active": "Documented in-the-wild abuse of this kind of exposure.",
    "public": "A well-known exploitation method or public tooling exists.",
    "none": "No public evidence of exploitation was found for this exposure.",
}


@dataclass(frozen=True)
class Decision:
    priority: str
    score: int
    rule: str
    exploitation: str
    exposure: str
    automatable: bool
    human_impact: str
    reasons: tuple[str, ...] = ()

    @property
    def rank(self) -> int:
        return PRIORITY_RANK[self.priority]

    @property
    def response_days(self) -> int | None:
        return RESPONSE_DAYS[self.priority]

    def as_dict(self) -> dict:
        return {
            "priority": self.priority,
            "score": self.score,
            "rule": self.rule,
            "inputs": {
                "exploitation": self.exploitation,
                "exposure": self.exposure,
                "automatable": self.automatable,
                "human_impact": self.human_impact,
            },
            "reasons": list(self.reasons),
            "response_days": self.response_days,
        }


def decide(
    *,
    exploitation: str,
    exposure: str,
    automatable: bool,
    human_impact: str,
    reasons: tuple[str, ...] = (),
) -> Decision:
    score = (
        EXPLOITATION_POINTS[exploitation]
        + EXPOSURE_POINTS[exposure]
        + int(bool(automatable))
        + IMPACT_POINTS[human_impact]
    )
    if exploitation == "active" and exposure == "open" and IMPACT_POINTS[human_impact] >= 2:
        priority, rule = "immediate", "Actively exploited, open to the internet, high human impact."
    elif score >= 6:
        priority, rule = "immediate", f"Score {score} of 7; 6 or more is Immediate."
    elif score >= 4:
        priority, rule = "urgent", f"Score {score} of 7; 4 to 5 is Urgent."
    elif score >= 2:
        priority, rule = "planned", f"Score {score} of 7; 2 to 3 is Planned."
    elif exploitation == "active":
        priority, rule = (
            "planned",
            f"Score {score} of 7, raised to Planned: exploitation is active.",
        )
    else:
        priority, rule = "monitor", f"Score {score} of 7; 0 to 1 is Monitor."
    return Decision(
        priority=priority,
        score=score,
        rule=rule,
        exploitation=exploitation,
        exposure=exposure,
        automatable=bool(automatable),
        human_impact=human_impact,
        reasons=reasons,
    )


def human_impact_for(
    *, baseline: str, category: str, life_safety_sector: bool, criticality: str
) -> tuple[str, str]:
    if criticality in CRITICALITY_IMPACT:
        level = CRITICALITY_IMPACT[criticality]
        return level, f"Set by the owner: the asset's criticality is {criticality}."
    reason = f"Baseline for this kind of system: {baseline.replace('_', ' ')}."
    if life_safety_sector and category in SECTOR_SENSITIVE_CATEGORIES:
        raised = IMPACT_LEVELS[min(IMPACT_POINTS[baseline] + 1, len(IMPACT_LEVELS) - 1)]
        if raised != baseline:
            return raised, f"{reason} Raised to {raised.replace('_', ' ')} in a life-safety sector."
    return baseline, reason


def exploitation_for(*, baseline: str, kev_cves: set[str]) -> tuple[str, str]:
    if kev_cves:
        return "active", f"{', '.join(sorted(kev_cves))} listed in CISA's KEV catalogue."
    return baseline, EXPLOITATION_REASON[baseline]
