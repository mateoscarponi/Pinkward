"""Evals of the remediation assistant (ADR 0013). They run in CI and never call a model.

1. Recorded answers of a model about the same Redis finding: the good ones
   pass every check, and every other one is caught by the check made for its mistake (an invented
   command or setting, an item without a source, an unknown source, an invented weakness or
   link, or a plan without the primary fix).
2. The built-in provider's draft for every entry of the knowledge base, fingerprints and change
   types alike, passes every check: it cites its sources, follows the primary fix and invents
   nothing.
"""

import json

import pytest
from django.core.management import CommandError, call_command

from assistant import checks, context, evals, providers, recordings, services
from assistant.models import Draft, Provider
from tests.test_assistant import ollama, redis  # noqa: F401  (fixtures)

EXPECTED = {
    "local/chat": [],
    "local/invented-command": ["commands"],
    "local/invented-setting": ["commands"],
    "local/uncited": ["citations"],
    "local/unknown-source": ["citations"],
    "local/invented-cve": ["facts"],
    "local/invented-link": ["facts"],
    "local/wrong-fix": ["fix"],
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
def test_each_recorded_answer_is_judged_by_the_right_check(redis, ollama, recording, failing):  # noqa: F811
    user, _, finding = redis(provider=Provider.LOCAL)
    ollama.chat = recordings.load(recording)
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


@pytest.mark.parametrize("entry", [pytest.param(e, id=name) for name, e in evals.cases()])
def test_the_offline_draft_of_every_knowledge_entry_passes_every_check(entry):
    built = evals.sources_for(entry)
    written = providers.offline(built)
    result = evals.judge(written, built)
    assert checks.passed(result), [check for check in result if not check.passed]
    cited = {source for item in written["steps"] for source in item["sources"]}
    assert set(built.steps) <= cited  # every step of the knowledge base, in the plan


def test_the_command_measures_the_built_in_rules(capsys, tmp_path):
    output = tmp_path / "result.json"
    call_command("evaluate_assistant", provider="offline", output=output)
    shown = capsys.readouterr().out
    count = len(list(evals.cases()))
    assert f"Asked {count} times; {count} answers." in shown
    assert "Refused by the checks: 0 " in shown
    assert json.loads(output.read_text(encoding="utf-8"))["models"] == ["built-in rules"]


def test_a_model_that_invents_is_counted_and_one_that_is_off_is_not():
    answers = iter(["invent", "good", "off", "invent"])

    def ask(built):
        kind = next(answers)
        if kind == "off":
            raise providers.ProviderError("It is off.")
        answer = providers.offline(built)
        if kind == "invent":
            first = answer["steps"][0]
            first["text"] += " Run `pip install made-up-hardener`."
        return answer, "made-up-model"

    result = evals.run(ask, repeat=2, limit=2)
    assert (result.asked, result.answered, result.refused) == (4, 3, 2)
    assert result.failed == {"commands": 2}
    assert result.no_answer == {"It is off.": 1}
    assert result.always == 0


def test_only_free_providers_exist():
    """Nothing in the platform may spend money, so no provider that charges can be chosen."""
    assert set(Provider.values) == {"offline", "local"}
    with pytest.raises(ValueError, match="not a provider"):
        evals.asker("hosted")
    with pytest.raises(CommandError):
        call_command("evaluate_assistant", "--provider", "hosted")


def test_few_answers_give_a_wide_interval():
    assert evals.interval(0, 0) == (0.0, 1.0)
    low, high = evals.interval(0, 10)
    assert low == 0
    assert 0.25 < high < 0.3
    low, high = evals.interval(50, 100)
    assert 0.40 < low < 0.41 < 0.59 < high < 0.6
