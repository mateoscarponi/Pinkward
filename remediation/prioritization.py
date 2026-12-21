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
# Response windows borrow three numbers of CISA's BOD 26-04, not its table (ADR 0003).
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

    @property
    def points(self) -> dict[str, int]:
        """What each input adds to the score."""
        return {
            "exploitation": EXPLOITATION_POINTS[self.exploitation],
            "exposure": EXPOSURE_POINTS[self.exposure],
            "automatable": int(self.automatable),
            "human_impact": IMPACT_POINTS[self.human_impact],
        }

    def as_dict(self) -> dict:
        return {
            "priority": self.priority,
            "base_priority": self.priority,
            "score": self.score,
            "rule": self.rule,
            "inputs": {
                "exploitation": self.exploitation,
                "exposure": self.exposure,
                "automatable": self.automatable,
                "human_impact": self.human_impact,
            },
            "points": self.points,
            "reasons": list(self.reasons),
            "response_days": self.response_days,
            "combinations": [],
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


# --- Explaining a decision ---------------------------------------------------------------------

LABELS = {
    "exploitation": {"none": "No evidence", "public": "Public method", "active": "Exploited"},
    "exposure": {"controlled": "Restricted", "open": "Open to the internet"},
    "automatable": {True: "Yes", False: "No"},
    "human_impact": {
        "low": "Low",
        "medium": "Medium",
        "high": "High",
        "very_high": "Very high",
    },
}
MAXIMUM = {"exploitation": 2, "exposure": 1, "automatable": 1, "human_impact": 3}
NAMES = {
    "exploitation": "Exploitation evidence",
    "exposure": "Exposure",
    "automatable": "Automatable",
    "human_impact": "Human impact",
}


def breakdown(decision: dict) -> list[dict]:
    """The score of a stored decision, input by input, with the points each one adds.

    Decisions stored before points were recorded are recomputed from their inputs.
    """
    inputs = decision.get("inputs") or {}
    if not inputs:
        return []
    points = decision.get("points") or {
        "exploitation": EXPLOITATION_POINTS.get(inputs.get("exploitation"), 0),
        "exposure": EXPOSURE_POINTS.get(inputs.get("exposure"), 0),
        "automatable": int(bool(inputs.get("automatable"))),
        "human_impact": IMPACT_POINTS.get(inputs.get("human_impact"), 0),
    }
    reasons = list(decision.get("reasons") or [])
    rows = []
    for index, key in enumerate(("exploitation", "exposure", "automatable", "human_impact")):
        rows.append(
            {
                "key": key,
                "name": NAMES[key],
                "value": LABELS[key].get(inputs.get(key), str(inputs.get(key))),
                "points": points.get(key, 0),
                "maximum": MAXIMUM[key],
                "reason": reasons[index] if index < len(reasons) else "",
            }
        )
    return rows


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


def exploitation_for(
    *,
    baseline: str,
    kev_cves: set[str],
    possible: int = 0,
    product: str = "",
    attacked: dict[str, str] | None = None,
    demonstrated: set[str] | frozenset[str] = frozenset(),
) -> tuple[str, str]:
    """``kev_cves`` are the exploited flaws this service has, as far as anyone can tell, and
    ``possible`` how many others its product had, in versions we cannot tell from this one.
    ``attacked`` are flaws of this service that only another source calls exploited (the flaw and
    who says so), and ``demonstrated`` those with a public example of an attack. Two sources that
    say the same thing are one fact: they never add up."""
    if kev_cves:
        named = sorted(kev_cves, reverse=True)
        more = f" and {len(named) - 3} more" if len(named) > 3 else ""
        return "active", f"{', '.join(named[:3])}{more} listed in CISA's KEV catalogue."
    if attacked:
        cve = max(attacked)
        return "active", f"{cve}: attackers use it, according to {attacked[cve]}."
    if possible and baseline != "active":
        flaws = "1 flaw" if possible == 1 else f"{possible} flaws"
        return "public", (
            f"CISA lists {flaws} of {product} that attackers use. We could not tell its version, "
            "so check whether yours is fixed."
        )
    if demonstrated and baseline == "none":
        return "public", f"There is a public example of how to attack {max(demonstrated)} (CISA)."
    return baseline, EXPLOITATION_REASON[baseline]
