"""Evals of the remediation assistant (ADR 0013). They run in CI and never call a model.

1. Recorded answers of a hosted and a local model about the same Redis finding: the good ones
   pass every check, and every other one is caught by the check made for its mistake (an invented
   command or setting, an item without a source, an unknown source, an invented weakness or
   link, or a plan without the primary fix).
2. The built-in provider's draft for every entry of the knowledge base, fingerprints and change
   types alike, passes every check: it cites its sources, follows the primary fix and invents
   nothing.
"""

import pytest

from assistant import checks, context, providers, recordings, services
from assistant.models import Draft, Provider
from knowledge.changes import PREFIX, TYPES, resolve
from knowledge.registry import get_knowledge_base
from remediation import prioritization
from tests.test_assistant import hosted, ollama, redis  # noqa: F401  (fixtures)

EXPECTED = {
    "hosted/good": [],
    "hosted/invented-command": ["commands"],
    "hosted/invented-setting": ["commands"],
    "hosted/uncited": ["citations"],
    "hosted/unknown-source": ["citations"],
    "hosted/invented-cve": ["facts"],
    "hosted/invented-link": ["facts"],
    "hosted/wrong-fix": ["fix"],
}


@pytest.mark.django_db
def test_the_recordings_are_about_the_test_finding(redis):  # noqa: F811
    _, _, finding = redis()
    built = context.build(finding)
    assert (finding.priority, finding.decision["base_priority"]) == ("urgent", "planned")
    assert [(s.id, s.kind) for s in built.sources] == [
        ("S1", "knowledge"),
        ("S2", "detected"),
        ("S3", "step"),
        ("S4", "step"),
        ("S5", "step"),
        ("S6", "priority"),
        ("S7", "chain"),
    ]


@pytest.mark.django_db
@pytest.mark.parametrize(("recording", "failing"), EXPECTED.items())
def test_each_recorded_answer_is_judged_by_the_right_check(redis, hosted, recording, failing):  # noqa: F811
    user, _, finding = redis(provider=Provider.HOSTED)
    hosted.body = recordings.load(recording)
    draft = services.request_draft(finding, user=user)
    services.write(draft.pk)
    draft.refresh_from_db()
    assert [check["id"] for check in draft.checks if not check["passed"]] == failing, draft.checks
    assert draft.status == (Draft.Status.FAILED if failing else Draft.Status.DRAFT)


@pytest.mark.django_db
def test_a_recorded_local_answer_passes_every_check(redis, ollama):  # noqa: F811
    user, _, finding = redis(provider=Provider.LOCAL)
    draft = services.request_draft(finding, user=user)
    assert draft.redactions == 2  # a model on this computer gets the redacted sources too
    services.write(draft.pk)
    draft.refresh_from_db()
    assert draft.status == Draft.Status.DRAFT, draft.checks
    assert draft.model == "example-local"
    assert ollama.requests[0]["body"]["messages"][1]["content"] == draft.sent


def entries():
    for fingerprint in get_knowledge_base().all():
        yield pytest.param(fingerprint, id=fingerprint.id)
    for type_id in TYPES:
        change_type = resolve(PREFIX + type_id)
        yield pytest.param(change_type, id=type_id)
        for check_id in change_type.checks:
            yield pytest.param(change_type.for_check(check_id), id=f"{type_id}:{check_id}")


VALUES = {
    "name": "example.com",
    "before": "ns1.example.net",
    "after": "ns1.example.org",
    "date": "2026-12-01",
    "fix": "Publish the record again.",
}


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


@pytest.mark.parametrize("entry", list(entries()))
def test_the_offline_draft_of_every_knowledge_entry_passes_every_check(entry):
    built = sources_for(entry)
    written = providers.offline(built)
    result = checks.run(
        written,
        sources=[source.as_dict() for source in built.sources],
        steps=built.steps,
        references=built.references,
    )
    assert checks.passed(result), [check for check in result if not check.passed]
    cited = {source for item in written["steps"] for source in item["sources"]}
    assert set(built.steps) <= cited  # every step of the knowledge base, in the plan
