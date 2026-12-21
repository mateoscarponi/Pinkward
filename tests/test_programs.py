"""Help programs (ADR 0032): an organization is in one only by its own administrator's decision,
the program sees counts, and no number gives away an organization that did not show its name.
Nothing here reaches the network or sends mail."""

from __future__ import annotations

import csv
import io
from datetime import timedelta

import pytest
from django.contrib.admin.sites import site as admin_site
from django.core import mail
from django.core.management import call_command
from django.db import IntegrityError, transaction
from django.test import RequestFactory
from django.urls import reverse
from django.utils import timezone

from core import audit_chain
from core.models import AuditEvent
from orgs.models import Membership, Organization
from programs import figures, services, tasks
from programs.models import Participation, Program, ProgramMonth, tidy_code
from remediation.models import Finding, Fix, RiskAcceptance
from scopes.models import Scope
from tests.test_consulting import grant, make_consultant, make_finding, org, other  # noqa: F401
from tests.test_inventory_import import verified_scope

pytestmark = pytest.mark.django_db

DAY = timedelta(days=1)


@pytest.fixture
def now():
    return timezone.now()


@pytest.fixture
def program(make_user, now):
    row = Program.objects.create(
        name="Harbor help",
        run_by="Harbor Chamber",
        about="We call you every month.",
        created_at=now - 200 * DAY,
    )
    row.person = make_user(username="helper")
    row.staff.add(row.person)
    return row


def terms(**extra):
    ends_on = timezone.localdate() + 90 * DAY
    return {"show_name": "no", "ends_on": ends_on.isoformat(), **extra}


def participate(program, organization, *, name=False, days_ago=100, by=None):
    row = services.join(
        organization,
        program,
        ends_on=timezone.localdate() + 90 * DAY,
        show_name=name,
        by=by,
    )
    row.joined_at = timezone.now() - days_ago * DAY
    row.save()
    return row


def member_with(make_org, program, problems, *, name=False, label="Zebra Bakery"):
    """An organization in the program with ``problems`` open ones, found after it joined."""
    organization = make_org(name=label)
    organization.network = verified_scope(organization, "192.0.2.0/24")
    row = participate(program, organization, name=name)
    for _ in range(problems):
        make_finding(organization, Finding.Priority.URGENT)
    return row


def events(organization, action):
    return AuditEvent.objects.filter(organization=organization, action=f"programs.{action}")


def page_of(client, program, person=None):
    client.force_login(person or program.person)
    return client.get(reverse("program_staff:page", args=[program.pk]))


# --- Joining and leaving --------------------------------------------------------------------------


def test_an_administrator_reads_what_is_seen_then_joins_and_leaves(client, org, program):  # noqa: F811
    client.force_login(org.admin)
    make_finding(org, Finding.Priority.URGENT)
    typed = program.code.lower().replace("-", " ")
    page = client.post(reverse("programs:look", args=[org.slug]), {"code": typed})
    text = page.content.decode()
    assert "Harbor Chamber" in text
    assert "We call you every month." in text
    assert "start with 1 open problem " in text
    assert not Participation.objects.exists()  # looking joins nothing
    assert not events(org, "joined").exists()

    client.post(reverse("programs:join", args=[org.slug]), {"code": program.code, **terms()})
    row = Participation.objects.get()
    assert (row.organization, row.joined_by, row.show_name) == (org, org.admin, False)
    assert events(org, "joined").get().details["ends_on"] == row.ends_on.isoformat()
    overview = client.get(reverse("programs:overview", args=[org.slug])).content.decode()
    assert "Harbor help" in overview
    assert "Only inside the totals" in overview

    edit = reverse("programs:edit", args=[org.slug, row.pk])
    assert client.get(edit).status_code == 200
    client.post(edit, terms(show_name="yes"))
    row.refresh_from_db()
    assert row.show_name
    assert events(org, "changed").get().details["changes"] == {"show_name": ["False", "True"]}
    client.post(edit, terms(show_name="yes"))
    assert events(org, "changed").count() == 1  # nothing changed, nothing recorded

    client.post(reverse("programs:leave", args=[org.slug, row.pk]))
    assert events(org, "left").get().actor == org.admin
    assert not Participation.objects.active().exists()
    assert client.get(edit).status_code == 404
    assert audit_chain.verify(audit_chain.chain_for(org.pk)).ok
    assert mail.outbox == []


def test_only_an_administrator_of_the_organization_decides(client, org, other, program, make_user):  # noqa: F811
    advisor = make_consultant(make_user)
    grant(org, advisor, "analyst", by=org.admin)
    row = participate(program, org)
    data = {"code": program.code, **terms()}
    cases = {
        org.viewer: 403,
        org.analyst: 403,
        advisor: 403,
        other.admin: 404,
        program.person: 404,
    }
    for person, expected in cases.items():
        client.force_login(person)
        for name, args in (("look", []), ("join", []), ("edit", [row.pk]), ("leave", [row.pk])):
            path = reverse(f"programs:{name}", args=[org.slug, *args])
            assert client.post(path, data).status_code == expected, (person, name)
    assert Participation.objects.active().get() == row
    client.force_login(advisor)  # who else helps them is not the consultant's business
    assert client.get(reverse("programs:overview", args=[org.slug])).status_code == 404
    client.force_login(org.viewer)
    assert client.get(reverse("programs:overview", args=[org.slug])).status_code == 200
    client.force_login(other.admin)  # through its own address, it finds nothing either
    path = reverse("programs:leave", args=[other.slug, row.pk])
    assert client.post(path).status_code == 404


@pytest.mark.parametrize("why", ["wrong", "empty", "changed", "closed", "training"])
def test_a_code_that_opens_nothing(client, org, program, why):  # noqa: F811
    code = {"wrong": "AAAAA-BBBBB", "empty": ""}.get(why, program.code)
    if why == "changed":
        client.force_login(program.person)
        client.post(reverse("program_staff:new_code", args=[program.pk]))
        program.refresh_from_db()
        assert program.code != code
    Program.objects.update(is_active=why != "closed", is_training=why == "training")
    client.force_login(org.admin)
    for name in ("look", "join"):
        path = reverse(f"programs:{name}", args=[org.slug])
        page = client.post(path, {"code": code, **terms()}, follow=True)
        assert "No program has this code" in page.content.decode()
    assert not Participation.objects.exists()


def test_codes_cannot_be_guessed_by_the_thousand(client, org, program):  # noqa: F811
    client.force_login(org.admin)
    path = reverse("programs:look", args=[org.slug])
    for _ in range(10):
        client.post(path, {"code": "WRONG"})
    page = client.post(path, {"code": program.code}, follow=True)
    assert "Too many codes" in page.content.decode()


@pytest.mark.parametrize(
    "bad",
    [{"ends_on": "2000-01-01"}, {"ends_on": "2999-01-01"}, {"ends_on": "x"}, {"show_name": "?"}],
)
def test_wrong_answers_join_nothing(client, org, program, bad):  # noqa: F811
    client.force_login(org.admin)
    data = {"code": program.code, **terms(**bad)}
    assert client.post(reverse("programs:join", args=[org.slug]), data).status_code == 400
    assert not Participation.objects.exists()


def test_one_participation_at_a_time(client, org, program):  # noqa: F811
    first = participate(program, org)
    client.force_login(org.admin)
    data = {"code": program.code, **terms()}
    page = client.post(reverse("programs:join", args=[org.slug]), data, follow=True)
    assert "already take part" in page.content.decode()
    with pytest.raises(IntegrityError), transaction.atomic():
        participate(program, org)
    # Past its end date, it is closed and a new one can start.
    Participation.objects.update(ends_on=timezone.localdate() - DAY)
    client.post(reverse("programs:join", args=[org.slug]), data)
    first.refresh_from_db()
    assert first.end_reason == "expired"
    assert Participation.objects.active().count() == 1


def test_the_code_is_read_however_it_is_typed():
    assert tidy_code(" abcde fghjk\n") == "ABCDE-FGHJK"
    assert tidy_code(None) == ""


# --- Who sees a program ---------------------------------------------------------------------------


def test_only_its_own_people_see_a_program(client, org, program, make_user):  # noqa: F811
    stranger = make_user(username="stranger")
    Program.objects.create(name="Another", run_by="B", about="b").staff.add(stranger)
    operator = make_user(username="operator", is_staff=True, is_superuser=True)
    participate(program, org, name=True, by=org.admin)
    for person in (stranger, operator, org.admin):
        client.force_login(person)
        assert client.get(reverse("program_staff:page", args=[program.pk])).status_code == 404
        assert client.get(reverse("program_staff:csv", args=[program.pk])).status_code == 404
        assert client.post(reverse("program_staff:new_code", args=[program.pk])).status_code == 404
    client.force_login(stranger)
    assert "Harbor" not in client.get(reverse("program_staff:mine")).content.decode()
    client.force_login(org.admin)
    assert client.get(reverse("program_staff:mine")).status_code == 404
    client.logout()
    assert client.get(reverse("program_staff:page", args=[program.pk])).status_code == 302
    assert not events(org, "figures_read").exists()


def test_running_a_program_opens_no_organization(client, org, program):  # noqa: F811
    participate(program, org, name=True)
    client.force_login(program.person)
    for name in ("orgs:dashboard", "remediation:list", "programs:overview"):
        assert client.get(reverse(name, args=[org.slug])).status_code == 404
    assert "Programs</a>" in client.get(reverse("program_staff:mine")).content.decode()


def test_someone_taken_out_of_the_program_or_a_closed_program(client, program):
    assert page_of(client, program).status_code == 200
    program.staff.clear()
    assert page_of(client, program).status_code == 404
    program.staff.add(program.person)
    Program.objects.update(is_active=False)
    assert page_of(client, program).status_code == 404


# --- What a program sees --------------------------------------------------------------------------


def test_a_name_appears_only_if_the_organization_chose_it(client, make_org, program):
    shown = member_with(make_org, program, 4, name=True, label="Open Bakery")
    for number in range(3):
        member_with(make_org, program, 4, label=f"Quiet Shop {number}")
    page = page_of(client, program)
    text = page.content.decode()
    assert "Open Bakery" in text
    assert "Quiet Shop" not in text
    assert "4 organizations take part" in text
    assert "192.0.2" not in text
    assert "Open service" not in text
    assert [row.own_figures["open"] for row in page.context["lines"]] == [4]
    assert page.context["month"].totals["found"] == 15  # 16, rounded
    # Everyone counted is told who looked, by name or not.
    for row in Participation.objects.all():
        read = events(row.organization, "figures_read").get()
        assert (read.actor, read.details["what"]) == (program.person, "page")
    page_of(client, program)
    assert events(shown.organization, "figures_read").count() == 2

    # It changes its mind: the line is erased, not only hidden.
    services.change(shown, ends_on=shown.ends_on, show_name=False, by=None)
    assert "Open Bakery" not in page_of(client, program).content.decode()
    shown.refresh_from_db()
    assert shown.own_figures == {}


@pytest.mark.parametrize("how", ["left", "ended", "expired"])
def test_an_organization_that_left_is_gone_at_once(client, make_org, program, how):
    row = member_with(make_org, program, 4, name=True)
    assert "Zebra Bakery" in page_of(client, program).content.decode()
    if how == "left":
        services.end(row, reason="left")
    else:
        Participation.objects.update(ends_on=timezone.localdate() - DAY)
    if how == "expired":
        assert tasks.run_daily().startswith("1 past their end date")
        assert events(row.organization, "expired").exists()
    page = page_of(client, program)
    assert "Zebra Bakery" not in page.content.decode()
    assert page.context["taking_part"] == 0
    assert events(row.organization, "figures_read").count() == 1  # only the first look
    if how != "ended":
        row.refresh_from_db()
        assert (row.own_figures, row.counted_in) == ({}, "")
    # Next month it is in nothing.
    month = services.publish(program, now=timezone.now() + 31 * DAY)
    assert month.organizations == 0


@pytest.mark.parametrize(
    ("named", "unnamed", "organizations", "left_out"),
    [
        (3, 2, 3, True),  # two would show once the three named lines are subtracted
        (3, 1, 3, True),
        (3, 3, 6, False),
        (3, 0, 3, False),
        (2, 2, None, True),  # and the two named ones are too few for a total
        (0, 2, None, True),
    ],
)
def test_no_total_gives_away_an_unnamed_organization(
    make_org, program, named, unnamed, organizations, left_out
):
    for number in range(named + unnamed):
        member_with(make_org, program, 5, name=number < named, label=f"Shop {number}")
    month = services.publish(program)
    assert month.unnamed_left_out is left_out
    assert bool(month.totals) is (organizations is not None)
    if organizations:
        assert (month.organizations, month.totals["found"]) == (organizations, 5 * organizations)
    # Whoever is in no figure is not told that somebody read one.
    counted = Participation.objects.exclude(counted_in="").count()
    assert counted == (named + unnamed if not left_out else named)


def test_an_organization_without_problems_hides_nobody(make_org, program):
    member_with(make_org, program, 20, label="The only one")
    for number in range(4):
        member_with(make_org, program, 0, label=f"Empty {number}")
    month = services.publish(program)
    assert month.unnamed_left_out
    assert month.totals == {}


def test_a_month_is_frozen_whoever_joins_or_leaves(client, make_org, program):
    rows = [member_with(make_org, program, 4, label=f"Shop {n}") for n in range(4)]
    before = page_of(client, program).context["month"].totals
    member_with(make_org, program, 9, name=True, label="Late Shop")
    services.end(rows[0], reason="left")
    make_finding(rows[1].organization, Finding.Priority.URGENT)
    page = page_of(client, program)
    assert page.context["month"].totals == before
    assert "Late Shop" not in page.content.decode()  # it waits for the next month
    assert ProgramMonth.objects.count() == 1


def test_who_joined_this_month_waits_for_the_next(make_org, program, now):
    row = member_with(make_org, program, 4, name=True)
    first_day = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    Participation.objects.update(joined_at=first_day + timedelta(seconds=1))
    assert services.publish(program).organizations == 0
    row.refresh_from_db()
    assert row.own_figures == {}
    Program.objects.update(created_at=now)
    program.refresh_from_db()
    ProgramMonth.objects.all().delete()
    assert services.publish(program) is None  # the program did not exist that month


def test_the_file_has_totals_only(client, make_org, program):
    row = member_with(make_org, program, 20, name=True)
    services.publish(program)
    client.force_login(program.person)
    path = reverse("program_staff:csv", args=[program.pk])

    def read():
        text = client.get(path).content.decode("utf-8-sig")
        assert "Shop" not in text
        assert "Zebra" not in text
        return list(csv.DictReader(io.StringIO(text)))

    (line,) = read()
    assert line["problems_found"] == line["organizations_counted"] == ""  # one alone
    assert line["note"].startswith("Too few")
    assert events(row.organization, "figures_read").get().details["what"] == "csv"
    for number in range(3):
        member_with(make_org, program, 4, label=f"Shop {number}")
    ProgramMonth.objects.all().delete()
    (line,) = read()
    assert line["organizations_counted"] == "4"
    assert line["problems_found"] == "30"  # 32
    assert line["share_fixed_in_30_days"] == "0.0"


def test_a_second_step_covers_the_people_of_the_program(client, make_org, program):
    row = member_with(make_org, program, 4, name=True)
    services.publish(program)
    Organization.objects.filter(pk=row.organization_id).update(
        second_step_due=timezone.localdate() - DAY
    )
    assert "Zebra Bakery" not in page_of(client, program).content.decode()


# --- The measure ----------------------------------------------------------------------------------


def test_the_measure_counts_from_the_day_of_joining(org, now):  # noqa: F811
    joined = now - 50 * DAY

    def problem(seen, *fixes):
        finding = make_finding(org, Finding.Priority.URGENT)
        Finding.objects.filter(pk=finding.pk).update(first_seen=now - seen * DAY)
        for fixed, proven, back in fixes:
            Fix.objects.create(
                finding=finding,
                fixed_at=now - fixed * DAY,
                proven=proven,
                came_back_at=now - back * DAY if back is not None else None,
            )
        return finding

    problem(80, (60, True, None))  # fixed before joining: not counted
    problem(80, (45, True, None))  # fixed 5 days after joining
    problem(80, (60, True, 40), (30, False, None))  # back after joining, fixed 10 days later
    problem(30, (28, True, 20))  # fixed in 2 days, and it came back
    problem(80)  # open for the 50 days
    accepted = problem(80)
    RiskAcceptance.objects.create(
        finding=accepted,
        reason="Old line",
        expires_on=timezone.localdate() + DAY,
        status=RiskAcceptance.Status.APPROVED,
        decided_by=org.admin,
        decided_at=now - 47 * DAY,
    )
    trap = problem(80)
    trap.asset.is_decoy = True
    trap.asset.save()

    line = figures.measure(figures.watched(org, joined, now))
    counts = {key: line[key] for key in figures.COUNTS}
    assert counts == {
        "found": 5,
        "open": 2,
        "fixed": 2,
        "verified": 1,
        "accepted": 1,
        "came_back": 1,
    }
    # Day 2: 4/5 open. The accepted one leaves on day 3. Day 5: x 2/3. Day 10: x 1/2.
    assert line["fixed_by"] == {"7": round(1 - 4 / 5 * 2 / 3, 3), "30": 0.733, "90": None}
    assert line["half_fixed_in_days"] == 10.0
    # As it stood 25 days ago: the one that came back was still fixed.
    then = figures.measure(figures.watched(org, joined, now - 25 * DAY))
    assert (then["fixed"], then["came_back"]) == (3, 0)
    # A network it no longer proves is hidden from the program as from the organization.
    Scope.objects.filter(pk=org.network.pk).update(verified_until=now - DAY)
    assert figures.watched(org, joined, now) == []


def test_a_few_never_read_as_none():
    few = [figures.Watched(3, False, "open", False, number == 0) for number in range(4)]
    result = figures.totals([few, few, few])
    assert result["came_back"] == "under 5"
    assert result["fixed"] == 0
    assert result["open"] == 10
    assert figures.totals([few, few]) == {}
    assert figures.totals([few[:1]] * 3) == {}


# --- The operator, and the training data ----------------------------------------------------------


def test_the_operator_creates_and_closes_but_adds_nobody(client, org, make_user):  # noqa: F811
    client.force_login(make_user(username="root", is_staff=True, is_superuser=True))
    helper = make_user(username="helper")
    data = {"name": "Clinic", "run_by": "University", "about": "Students help."}
    page = client.post(
        reverse("admin:programs_program_add"), {**data, "staff": [helper.pk], "is_active": "on"}
    )
    assert page.status_code == 302
    program = Program.objects.get()
    assert len(program.code) == 23
    saved = AuditEvent.objects.get(action="programs.program_saved")
    assert saved.details["staff"] == ["helper"]
    row = participate(program, org)
    client.post(
        reverse("admin:programs_program_change", args=[program.pk]), {**data, "staff": [helper.pk]}
    )
    row.refresh_from_db()
    assert row.end_reason == "closed"
    assert events(org, "program_closed").exists()

    request = RequestFactory().get("/")
    request.user = helper
    participations = admin_site.get_model_admin(Participation)
    assert not participations.has_add_permission(request)
    assert not participations.has_change_permission(request)
    assert not participations.has_delete_permission(request)
    assert not admin_site.get_model_admin(Program).has_delete_permission(request)
    # An administrator of an organization has no way to make one.
    client.force_login(org.admin)
    assert client.get(reverse("admin:programs_program_add")).status_code in (302, 403)


def test_the_training_organization_takes_part_in_one(client, make_user):
    trainer = make_user(username="trainer")
    for _ in range(2):
        call_command("load_training_data", username="trainer", history=True, stdout=io.StringIO())
    row = Participation.objects.get()
    assert row.program.is_training
    assert row.show_name
    assert row.own_figures["open"] > 0
    assert row.own_figures["verified"] > 0
    client.force_login(trainer)
    text = client.get(reverse("program_staff:page", args=[row.program_id])).content.decode()
    assert "training program" in text
    assert "Too few organizations" in text
    assert row.organization.name in text
    assert Membership.objects.filter(organization=row.organization).count() == 1
