"""Insurance and questionnaires: what a person declares never mixes with what was checked."""

import io
import json
import zipfile
from datetime import timedelta

import pytest
from django.core.management import call_command
from django.urls import reverse
from django.utils import timezone
from django.utils.html import strip_tags

from core.models import AuditEvent
from insurance import seen, services
from insurance.models import Declaration
from insurance.questions import DECLARED
from inventory.management.commands.load_training_data import DEFAULT_NAMES
from inventory.models import Asset
from knowledge.registry import definition
from orgs.models import Membership, Organization
from posture.models import CheckResult
from remediation.models import Finding
from reports.services import evidence, score
from tests.test_consulting import grant, make_consultant
from tests.test_inventory_import import verified_scope
from validation.egress import PROTECTED_REFUSAL
from validation.models import Probe, TestRun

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


# --- What the platform saw ------------------------------------------------------------------------


def service(org, ip="192.0.2.10", port=3389, fingerprint="rdp-remote-desktop", **fields):
    now = timezone.now()
    asset = Asset.objects.create(
        organization=org,
        scope=org.network,
        ip=ip,
        port=port,
        fingerprint_id=fingerprint,
        first_seen=now,
        last_seen=now,
    )
    return Finding.objects.create(
        organization=org,
        asset=asset,
        fingerprint_id=fingerprint,
        title=fingerprint,
        **{"priority": "urgent", "first_seen": now, "last_seen": now, **fields},
    )


def look(org, kind="sweep", **fields):
    run = TestRun.objects.create(
        organization=org,
        scope=org.network,
        kind=kind,
        level=1,
        **{
            "status": "completed",
            "finished_at": timezone.now(),
            "probes_sent": 5,
            "sweep": {"complete": True, "known": 0},
            **fields,
        },
    )
    return run


@pytest.fixture
def network(org):
    org.network = verified_scope(org, "192.0.2.0/28")
    return org


def test_nothing_looked_at_is_never_shown_as_fine(org):
    shown = services.rows(org)
    assert {r["state"] for r in shown} == {"not_checked"}
    assert "No network has been proven" in shown[0]["looked"]


def test_a_problem_seen_is_an_answer_with_its_place_and_date(network):
    service(network)
    shown = row(network, "remote-control")
    assert (shown["state"], shown["answer"]) == ("verified", "Yes")
    assert "192.0.2.10:3389/tcp" in shown["why"]
    assert str(timezone.localdate()) in shown["looked"]
    assert "1 way in" in row(network, "mfa-remote")["looked"]
    assert row(network, "mfa-remote")["state"] == "not_checked"  # seeing it answers nothing


def test_an_accepted_risk_is_still_there(network):
    service(network, status=Finding.Status.ACCEPTED)
    shown = row(network, "remote-control")
    assert shown["answer"] == "Yes"
    assert "accept the risk of 1; it is still there" in shown["why"]


def test_seeing_nothing_counts_only_when_everything_was_looked_at_lately(network):
    def state():
        return row(network, "remote-control")["state"]

    assert state() == "not_checked"
    part = look(network, sweep={"complete": False, "known": 0})
    assert state() == "not_checked"
    part.delete()
    whole = look(network)
    assert state() == "verified"
    assert "Every address of 1 proven network" in row(network, "remote-control")["looked"]
    # Some sign-in pages are never recognised, whatever was looked at.
    assert row(network, "management-pages")["state"] == "not_checked"
    second = verified_scope(network, "198.51.100.0/28")
    assert state() == "not_checked"
    second.delete()
    # The walk leaves out the addresses on record: an ordinary test has to cover them.
    TestRun.objects.filter(pk=whole.pk).update(sweep={"complete": True, "known": 1})
    assert state() == "not_checked"
    test = look(network, kind="scope", sweep={})
    assert state() == "verified"
    refused = Probe.objects.create(run=test, action="tcp", level=1, outcome="denied", detail="rate")
    TestRun.objects.filter(pk=test.pk).update(probes_denied=1)
    assert state() == "not_checked"
    Probe.objects.filter(pk=refused.pk).update(detail=PROTECTED_REFUSAL)
    assert state() == "verified"
    TestRun.objects.update(finished_at=timezone.now() - timedelta(days=91))
    assert state() == "not_checked"


def test_host_names_on_other_networks_are_named_as_not_looked_at(network):
    domain = verified_scope(network, "example.com", kind="domain")
    now = timezone.now()
    Asset.objects.create(
        organization=network,
        scope=domain,
        kind=Asset.Kind.HOSTNAME,
        identifier="shop.example.com",
        details={"a": ["203.0.113.9"]},
        first_seen=now,
        last_seen=now,
    )
    look(network)
    assert "Not looked at: 1 host name" in row(network, "remote-control")["looked"]


def test_a_flaw_attackers_use_and_late_fixes_are_told(network):
    cve = {"id": "CVE-2024-21762", "active": True, "kev": True}
    service(
        network,
        port=443,
        fingerprint="ssl-vpn-gateway",
        cves=[cve],
        due_at=timezone.now() - timedelta(days=1),
    )
    assert row(network, "attacked-flaws")["answer"] == "Yes"
    late = row(network, "late-fixes")
    assert (late["state"], late["answer"]) == ("verified", "1 late")
    Finding.objects.update(status="resolved", verified_fixed_at=timezone.now(), cves=[])
    assert row(network, "attacked-flaws")["state"] == "not_checked"
    fixed = row(network, "late-fixes")
    assert fixed["answer"] == "None late"
    assert "1 fixed, and a new test proved it" in fixed["why"]


def test_old_software_is_not_known_until_every_version_is(network):
    finding = service(network)
    look(network, sweep={"complete": True, "known": 0})
    assert "Of 1 we do not know the version" in row(network, "old-software")["why"]
    today = timezone.localdate()
    Asset.objects.filter(pk=finding.asset_id).update(support_ends=today + timedelta(days=500))
    assert row(network, "old-software")["state"] == "verified"
    Asset.objects.filter(pk=finding.asset_id).update(support_ends=today - timedelta(days=1))
    assert row(network, "old-software")["answer"] == "Yes"


def test_settings_count_when_every_domain_was_checked_lately(org):
    now = timezone.now()

    def check(name, check_id, status, kind=Asset.Kind.DOMAIN):
        scope = org.scopes.filter(value="example.com").first() or verified_scope(
            org, "example.com", kind="domain"
        )
        asset, _ = Asset.objects.get_or_create(
            organization=org,
            kind=kind,
            identifier=name,
            defaults={
                "scope": scope,
                "details": {"a": ["192.0.2.1"]},
                "first_seen": now,
                "last_seen": now,
            },
        )
        CheckResult.objects.update_or_create(
            organization=org,
            asset=asset,
            check_id=check_id,
            defaults={"status": status, "summary": f"{check_id} {status}", "checked_at": now},
        )

    check("example.com", "spf", "pass")
    assert row(org, "forged-mail")["state"] == "not_checked"  # DMARC is missing
    check("example.com", "dmarc", "pass")
    assert row(org, "forged-mail")["answer"] == "Yes"
    check("example.com", "dmarc", "warn")
    assert row(org, "forged-mail")["answer"] == "Not everywhere"
    CheckResult.objects.update(checked_at=now - timedelta(days=31))
    assert row(org, "forged-mail")["state"] == "not_checked"

    check("example.com", "tls", "pass")
    check("mx.example.com", "tls", "error", kind=Asset.Kind.HOSTNAME)
    shown = row(org, "encryption")
    assert shown["state"] == "verified"
    assert "Not judged: mx.example.com" in shown["why"]
    assert "1 of 2 host names" in shown["looked"]


# --- The page and the pack ------------------------------------------------------------------------


def test_the_page_never_promises_anything_and_needs_no_network(network, client):
    service(network)
    say(client, network)
    text = strip_tags(client.get(url("overview", network)).content.decode()).lower()
    for word in ("compliant", "insurable", "certified", " met ", "/ 100"):
        assert word not in text, word
    assert "not a certificate" in text
    order = [r["id"] for r in services.rows(network)]
    assert order[0] == "remote-control"
    assert order[-len(DECLARED) :] == [q.id for q in DECLARED]


def test_the_evidence_pack_carries_the_same_rows(network, client):
    service(network)
    say(client, network, note="With passkeys")
    pack = client.get(reverse("reports:evidence", args=[network.slug]))
    with zipfile.ZipFile(io.BytesIO(pack.content)) as archive:
        data = json.loads(archive.read("insurance.json"))
        manifest = json.loads(archive.read("manifest.json"))
    assert data["questions"] == services.rows(network)
    assert "insurance.json" in {f["path"] for f in manifest["files"]}


def test_the_training_organization_shows_the_three_states(make_user):
    make_user(username="trainer")
    call_command("load_training_data", username="trainer", history=True, stdout=io.StringIO())
    org = Organization.objects.get(name=DEFAULT_NAMES["logistics"])
    shown = services.rows(org)
    assert {r["state"] for r in shown} == {"verified", "declared", "not_checked"}


def test_every_kind_of_problem_a_question_names_exists():
    named = seen.WAYS_IN.union(
        *(q.fingerprints for q in (seen.REMOTE_CONTROL, seen.MANAGEMENT, seen.DATA))
    )
    assert all(definition(fingerprint) for fingerprint in named)
