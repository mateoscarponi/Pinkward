"""Insurance and questionnaires: what a person declares never mixes with what was checked."""

from datetime import timedelta

import pytest
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from insurance import services
from insurance.models import Declaration
from insurance.questions import DECLARED
from orgs.models import Membership
from reports.services import evidence, score
from tests.test_consulting import grant, make_consultant

pytestmark = pytest.mark.django_db


def url(name, org):
    return reverse(f"insurance:{name}", args=[org.slug])


def say(client, org, question="mfa-email", **data):
    day = timezone.localdate() + timedelta(days=90)
    data = {"answer": "yes", "note": "", "look_again_on": day, "stand_behind": "on", **data}
    return client.post(f"{url('answer', org)}?question={question}", data)


def row(org, question):
    return next(r for r in services.rows(org) if r["id"] == question)


@pytest.fixture
def org(member, client):
    admin, organization, _ = member(role=Membership.Role.ADMIN)
    organization.admin = admin
    client.force_login(admin)
    return organization


# --- What a person declares -----------------------------------------------------------------------


def test_an_answer_shows_who_said_it_when_and_that_they_stand_behind_it(org, client):
    before = row(org, "mfa-email")
    assert (before["state"], before["answer"]) == ("not_checked", "Not known")
    assert say(client, org, note="With passkeys").status_code == 302
    after = row(org, "mfa-email")
    assert (after["state"], after["answer"]) == ("declared", "Yes")
    assert org.admin.username in after["why"]
    assert str(timezone.localdate()) in after["why"]
    assert "stands behind it, not Pinkward" in after["why"]
    assert "cannot be seen from outside" in after["looked"]
    page = client.get(url("overview", org)).content.decode()
    assert "With passkeys" in page
    event = AuditEvent.objects.get(action="insurance.declared")
    assert event.details["answer"] == "yes"
    assert "passkeys" not in str(event.details)  # the note may say too much for the log


def test_answering_again_replaces_the_answer_and_its_date(org, client):
    say(client, org)
    Declaration.objects.update(said_on=timezone.localdate() - timedelta(days=80))
    say(client, org, answer="no")
    said = Declaration.objects.get(organization=org)
    assert (said.answer, said.said_on) == ("no", timezone.localdate())


def test_an_expired_or_not_known_answer_is_no_answer(org, client):
    say(client, org)
    say(client, org, question="logs", answer="not_known")
    Declaration.objects.filter(question="mfa-email").update(look_again_on=timezone.localdate())
    expired = row(org, "mfa-email")
    assert (expired["state"], expired["answer"]) == ("not_checked", "Not known")
    assert "expired" in expired["why"]
    assert row(org, "logs")["state"] == "not_checked"


@pytest.mark.parametrize(
    "bad",
    [
        {"answer": "maybe"},
        {"answer": ""},
        {"answer": "partly"},  # without saying which part is missing
        {"stand_behind": ""},
        {"look_again_on": "soon"},
        {"look_again_on": "2020-01-01"},
        {"look_again_on": "2099-01-01"},
        {"note": "x" * 301},
    ],
)
def test_a_wrong_answer_is_refused_and_nothing_is_kept(org, client, bad):
    assert say(client, org, **bad).status_code == 200
    assert not Declaration.objects.exists()


def test_only_the_questions_of_the_list_exist(org, client):
    assert len({q.id for q in DECLARED}) == len(DECLARED)
    assert say(client, org, question="telepathy").status_code == 404
    assert client.get(url("answer", org)).status_code == 404


def test_only_an_administrator_of_the_organization_answers(org, client, member, make_user):
    analyst, _, _ = member(role=Membership.Role.ANALYST, org=org)
    advisor = make_consultant(make_user)
    grant(org, advisor, "analyst")
    for person in (analyst, advisor):
        client.force_login(person)
        assert client.get(url("overview", org)).status_code == 200
        assert "?question=" not in client.get(url("overview", org)).content.decode()
        assert say(client, org).status_code == 403
    stranger, _, _ = member()
    client.force_login(stranger)
    assert client.get(url("overview", org)).status_code == 404
    assert say(client, org).status_code == 404
    assert not Declaration.objects.exists()


def test_a_declaration_never_reaches_a_control_or_the_score(org):
    before, points = evidence(org), score(org)
    for question in DECLARED:
        Declaration.objects.create(
            organization=org,
            question=question.id,
            answer="yes",
            look_again_on=timezone.localdate() + timedelta(days=30),
        )
    assert evidence(org) == before
    assert score(org) == points
