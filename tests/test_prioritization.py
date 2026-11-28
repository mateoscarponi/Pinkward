import itertools

import pytest

from remediation.prioritization import (
    IMPACT_LEVELS,
    PRIORITY_RANK,
    decide,
    exploitation_for,
    human_impact_for,
)

EXPLOITATION = ("none", "public", "active")
EXPOSURE = ("controlled", "open")
AUTOMATABLE = (False, True)


@pytest.mark.parametrize(
    ("inputs", "expected"),
    [
        (("active", "open", True, "high"), "immediate"),
        (("active", "open", False, "high"), "immediate"),  # explicit rule, score 5
        (("public", "open", True, "very_high"), "immediate"),  # score 6
        (("active", "open", True, "low"), "urgent"),  # score 4
        (("none", "open", True, "medium"), "planned"),  # score 3
        (("active", "controlled", False, "low"), "planned"),  # active floor
        (("none", "controlled", False, "medium"), "monitor"),
        (("none", "controlled", False, "low"), "monitor"),
    ],
)
def test_examples(inputs, expected):
    exploitation, exposure, automatable, impact = inputs
    decision = decide(
        exploitation=exploitation, exposure=exposure, automatable=automatable, human_impact=impact
    )
    assert decision.priority == expected
    assert decision.rule


def test_model_is_monotonic_over_all_48_combinations():
    """More evidence, exposure, automation or impact never lowers the priority."""
    dimensions = (EXPLOITATION, EXPOSURE, AUTOMATABLE, IMPACT_LEVELS)
    combos = list(itertools.product(*dimensions))
    assert len(combos) == 48

    def rank(combo):
        e, x, a, i = combo
        return PRIORITY_RANK[
            decide(exploitation=e, exposure=x, automatable=a, human_impact=i).priority
        ]

    for combo in combos:
        for axis, values in enumerate(dimensions):
            position = values.index(combo[axis])
            if position + 1 < len(values):
                higher = list(combo)
                higher[axis] = values[position + 1]
                assert rank(tuple(higher)) >= rank(combo), (combo, axis)


def test_response_windows():
    immediate = decide(
        exploitation="active", exposure="open", automatable=True, human_impact="high"
    )
    monitor = decide(
        exploitation="none", exposure="controlled", automatable=False, human_impact="low"
    )
    assert immediate.response_days == 3
    assert monitor.response_days is None
    assert immediate.as_dict()["inputs"]["exploitation"] == "active"


def test_human_impact_rules():
    assert (
        human_impact_for(
            baseline="medium",
            category="industrial-and-building",
            life_safety_sector=True,
            criticality="unknown",
        )[0]
        == "high"
    )
    assert (
        human_impact_for(
            baseline="medium", category="cameras", life_safety_sector=True, criticality="unknown"
        )[0]
        == "medium"
    )
    assert (
        human_impact_for(
            baseline="very_high",
            category="industrial-and-building",
            life_safety_sector=True,
            criticality="unknown",
        )[0]
        == "very_high"
    )
    level, reason = human_impact_for(
        baseline="low",
        category="industrial-and-building",
        life_safety_sector=False,
        criticality="safety",
    )
    assert level == "very_high"
    assert "owner" in reason


def test_kev_listing_means_active_exploitation():
    assert exploitation_for(baseline="none", kev_cves={"CVE-2021-36260"})[0] == "active"
    assert exploitation_for(baseline="public", kev_cves=set())[0] == "public"
