"""Calling back to check: the organization's rule, and the drills that a person runs by hand."""

from datetime import timedelta

import pytest
from django.core import mail
from django.urls import reverse
from django.utils import timezone

from callbacks import services
from callbacks.models import CallbackDrill, Procedure
from callbacks.scenes import SCENES, SITUATIONS, new_word
from core.models import AuditEvent
from orgs.models import Membership

pytestmark = pytest.mark.django_db

RULE = {
    "known_numbers": "The supplier list in the accounts program",
    "second_person": "The office manager",
    "amount": "$1,000",
    "waiting_hours": "24",
    "helpers": "Only our IT company, after we call them",
    "tell": "The IT lead",
}


def url(name, org, *args):
    return reverse(f"callbacks:{name}", args=[org.slug, *args])


def begin(client, org, area="money", scene="new-account"):
    client.post(url("start", org), {"area": area, "scene": scene})
    return org.callback_drills.first()


def test_the_rule_is_written_with_the_organizations_own_words(client, member):
    user, org, _ = member()
    client.force_login(user)
    assert "Not written yet" in client.get(url("overview", org)).content.decode()
    client.post(url("procedure", org), RULE)
    text = client.get(url("overview", org)).content.decode()
    assert "From $1,000, ask for a second yes: The office manager" in text
    assert "Wait 24 hours" in text
    assert "Only our IT company" in text
    client.post(url("procedure", org), {**RULE, "amount": "", "waiting_hours": "0"})
    text = client.get(url("overview", org)).content.decode()
    assert "Ask for a second yes" in text
    assert "Wait 0" not in text
    assert Procedure.objects.count() == 1


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("second_person", "someone@example.com"),
        ("known_numbers", "+1 555 010 0100"),
        ("tell", "password: hunter2"),
        ("waiting_hours", "241"),
        ("waiting_hours", "-1"),
        ("helpers", ""),
    ],
)
def test_the_rule_refuses_numbers_addresses_and_keys(client, member, field, value):
    user, org, _ = member()
    client.force_login(user)
    assert client.post(url("procedure", org), {**RULE, field: value}).status_code == 200
    assert not Procedure.objects.exists()


def test_a_drill_from_the_scene_to_the_result_sends_nothing(client, member):
    user, org, _ = member()
    client.force_login(user)
    drill = begin(client, org)
    word = drill.word
    page = client.get(url("drill", org, drill.pk)).content.decode()
    assert word in page
    assert "We changed banks" in page
    client.post(url("drill", org, drill.pk), {"result": "checked", "minutes": ""})
    drill.refresh_from_db()
    assert drill.done_at is None  # the minutes were missing
    client.post(url("drill", org, drill.pk), {"result": "checked", "minutes": "7"})
    drill.refresh_from_db()
    assert (drill.result, drill.minutes, drill.word) == ("checked", 7, "")
    assert client.post(url("drill", org, drill.pk), {"result": "not-checked"}).status_code == 404
    assert client.post(url("cancel", org, drill.pk)).status_code == 404
    assert "1 of 1" in client.get(url("overview", org)).content.decode()
    assert mail.outbox == []
    assert not any(word in str(entry.__dict__) for entry in AuditEvent.objects.all())


@pytest.mark.parametrize(
    "data",
    [{}, {"result": "maybe"}, {"result": "checked", "minutes": "601"}, {"result": "checked"}],
)
def test_a_result_that_makes_no_sense_is_not_kept(client, member, data):
    user, org, _ = member()
    client.force_login(user)
    drill = begin(client, org)
    client.post(url("drill", org, drill.pk), data)
    drill.refresh_from_db()
    assert drill.done_at is None


def test_an_unknown_scene_or_area_and_too_many_open_drills_are_refused(client, member):
    user, org, _ = member()
    client.force_login(user)
    assert begin(client, org, area="Jane from accounts") is None
    assert begin(client, org, scene="nope") is None
    for _ in range(services.MOST_OPEN + 1):
        begin(client, org)
    assert org.callback_drills.count() == services.MOST_OPEN
    client.post(url("cancel", org, org.callback_drills.first().pk))
    assert org.callback_drills.count() == services.MOST_OPEN - 1


def test_progress_is_counts_by_area_and_quarter(member):
    _, org, _ = member()
    now = timezone.now()
    for area, ago, minutes in (("money", 200, None), ("money", 1, 9), ("it", 1, 5)):
        day = now - timedelta(days=ago)
        CallbackDrill.objects.create(
            organization=org,
            area=area,
            scene_id="new-account",
            started_at=day,
            done_at=day,
            result="not-checked" if minutes is None else "checked",
            minutes=minutes,
        )
    results = services.results(org)
    assert results["all"] == {"label": "All", "drills": 3, "checked": 2, "minutes": 7}
    areas = {row["label"]: (row["checked"], row["drills"]) for row in results["areas"]}
    assert areas == {"Payments and accounts": (1, 2), "Computers and sign-ins": (1, 1)}
    assert results["quarters"][-1]["minutes"] is None  # nobody checked: not known, never zero
    assert services.next_scene(org) != "new-account"


def test_a_viewer_never_sees_the_word_and_others_see_nothing(client, member):
    user, org, _ = member()
    client.force_login(user)
    drill = begin(client, org)
    viewer, _, _ = member(role=Membership.Role.VIEWER, org=org)
    client.force_login(viewer)
    assert drill.word not in client.get(url("overview", org)).content.decode()
    assert client.get(url("drill", org, drill.pk)).status_code == 403
    assert client.post(url("start", org), {}).status_code == 403
    stranger, theirs, _ = member()
    client.force_login(stranger)
    assert client.get(url("overview", org)).status_code in (403, 404)
    assert client.get(url("drill", theirs, drill.pk)).status_code == 404


def test_every_situation_has_scenes_and_words_change():
    assert {scene.situation for scene in SCENES} == set(SITUATIONS)
    assert len({new_word() for _ in range(20)}) > 15
