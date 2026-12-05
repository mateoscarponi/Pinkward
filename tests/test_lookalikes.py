"""Look-alike domains (ADR 0010): variants, certificate logs, DNS, findings, people's decisions,
takedown requests and the weekly check. Every answer is recorded: nothing leaves the test."""

import socket
from datetime import timedelta

import pytest
import requests
from django.core import mail
from django.core.exceptions import PermissionDenied, ValidationError
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from knowledge import checks as knowledge_checks
from knowledge.lookalikes import get_data, parse
from knowledge.schema import SchemaError
from lookalikes import findings, services, tasks, training
from lookalikes.models import Lookalike, LookalikeCheck
from lookalikes.variants import (
    SEARCH_COVERS,
    TECHNIQUES,
    Brand,
    brand_for,
    classify,
    lookups,
    variants,
)
from monitoring.models import MonitoringRun
from notices import contacts, workflow
from notices.models import Notice
from orgs.models import Membership
from remediation.models import Finding
from scopes.models import Scope
from tests.test_inventory_import import verified_scope

DATA = get_data()
EXAMPLE = Brand(domain="example.com", label="example", suffix="com")


# --- Data and variants ----------------------------------------------------------------------------


def _raw():
    import yaml

    from knowledge.lookalikes import LOOKALIKES_FILE

    return yaml.safe_load(LOOKALIKES_FILE.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: d.update(extra=1), "unknown keys"),
        (lambda d: d.pop("words"), "missing keys"),
        (lambda d: d.update(version=2), "unsupported version"),
        (lambda d: d.update(min_search_length=2), "min_search_length"),
        (lambda d: d["endings"].append("Not A Label"), "lower-case DNS label"),
        (lambda d: d["words"].append(d["words"][0]), "duplicate"),
        (lambda d: d["look_alike"].update(l=["lll"]), "one or two letters"),
        (lambda d: d["other_scripts"].update(a=["a"]), "not its own look-alike"),
        (lambda d: d["other_scripts"].update(b=["\u0431\u0431"]), "one character"),
        (lambda d: d["other_scripts"].update(b=["\u0412"]), "not a lower-case letter"),
        (lambda d: d["other_scripts"].update(b=["\u0430"]), "imitates one letter"),
        (lambda d: d.update(public_suffixes=["uk"]), "two-label endings"),
        (lambda d: d.update(keyboard=["QWERTY"]), "keyboard"),
    ],
)
def test_lookalike_data_is_validated(change, message):
    data = _raw()
    change(data)
    with pytest.raises(SchemaError, match=message):
        parse(data)


def test_system_check_reports_invalid_lookalike_data(monkeypatch):
    def broken():
        raise SchemaError("lookalikes.yaml: bad")

    monkeypatch.setattr(knowledge_checks, "load_lookalikes", broken)
    errors = knowledge_checks.knowledge_base_is_valid()
    assert [error.id for error in errors] == ["knowledge.E004"]


@pytest.mark.parametrize("domain", ["example.com", "saltmarsh.co.uk", "ab.net", "logistics.org"])
def test_every_variant_is_recognised_as_its_own_technique(domain):
    brand = brand_for(domain, DATA)
    generated = variants(brand, DATA)
    assert generated
    assert brand.domain not in generated
    for name, technique in generated.items():
        match = classify(name, brand, DATA)
        assert match is not None, name
        assert match.techniques[0] == technique, name


@pytest.mark.parametrize(
    ("name", "techniques", "explanation"),
    [
        ("examp1e.test", ("look-alike", "ending"), '"1" instead of "l", and it ends in .test'),
        ("example.net", ("ending",), "it ends in .net instead of .com"),
        ("exampel.com", ("swap",), '"l" and "e" are swapped'),
        ("exmple.com", ("missing",), 'the letter "a" is missing'),
        ("exaample.com", ("double",), '"a" is doubled'),
        ("examples.com", ("extra",), 'an extra "s" at the end'),
        ("exam-ple.com", ("hyphen",), "a hyphen added"),
        ("example-login.test", ("word", "ending"), 'your name with "login"'),
        ("secure-example.com", ("word",), 'your name with "secure"'),
        ("exarnple.com", ("look-alike",), '"rn" instead of "m"'),
        ("exomple.com", ("vowel",), '"o" instead of "a"'),
        ("xn--exmple-4nf.com", ("other-script",), 'Cyrillic letter in place of "a"'),
    ],
)
def test_names_are_classified_in_plain_words(name, techniques, explanation):
    match = classify(name, EXAMPLE, DATA)
    assert match is not None
    assert match.techniques == techniques
    assert explanation in match.explanation


def test_other_alphabets_read_as_people_see_them():
    match = classify("www.xn--exmple-4nf.test", EXAMPLE, DATA)
    assert match.name == "xn--exmple-4nf.test"
    assert match.display == "ex\u0430mple.test"
    whole = "".join(DATA.other_scripts[letter][0] for letter in "ace")
    brand = Brand(domain="ace.com", label="ace", suffix="com")
    found = classify(whole.encode("idna").decode() + ".com", brand, DATA)
    assert found.explanation == "written entirely in Cyrillic letters"


@pytest.mark.parametrize(
    "name",
    [
        "example.com",
        "www.example.com",
        "shop.example.co.uk",  # one of the organization's own domains
        "counterexample.test",  # only contains the name
        "example.com.attacker.test",  # the name inside someone else's domain
        "exampleexample.com",
        "xn--zz-zzz.com",
        "not a name",
        "",
    ],
)
def test_own_and_unrelated_names_are_left_out(name):
    assert classify(name, EXAMPLE, DATA, own={"example.co.uk"}) is None


def test_lookups_ask_for_every_ending_and_take_turns():
    week_one = lookups(EXAMPLE, DATA, limit=10, week=1)
    week_two = lookups(EXAMPLE, DATA, limit=10, week=2)
    assert len(week_one) == len(week_two) == 10
    assert all(question.endswith(".%") for question in week_one)
    assert week_one[:5] == week_two[:5]  # the most deceptive variants every week
    assert week_one[5:] != week_two[5:]
    assert week_one[0].startswith("xn--")  # other alphabets first
    long_brand = {question[:-2] for question in lookups(EXAMPLE, DATA, limit=1000, week=0)}
    covered = {
        name.rsplit(".", 1)[0]
        for name, technique in variants(EXAMPLE, DATA).items()
        if technique in SEARCH_COVERS
    }
    assert not long_brand & covered  # the name search already finds those
    short = Brand(domain="ab.net", label="ab", suffix="net")
    assert lookups(short, DATA, limit=4, week=0)[0] == "ab.%"
    assert lookups(EXAMPLE, DATA, limit=0, week=0) == []


def test_every_technique_has_a_plain_label():
    assert all(label and label[0].isupper() for label in TECHNIQUES.values())


# --- The organization ----------------------------------------------------------------------------


@pytest.fixture
def org(member):
    user, organization, _ = member(role=Membership.Role.ADMIN)
    verified_scope(organization, "example.com", kind=Scope.Kind.DOMAIN)
    return organization, user


@pytest.fixture
def training_org(member):
    user, organization, _ = member(role=Membership.Role.ADMIN, is_training=True)
    verified_scope(organization, "example.com", kind=Scope.Kind.DOMAIN)
    verified_scope(organization, "192.0.2.0/24")
    return organization, user


def certificate(log_id, *names, days=3, now=None):
    issued = (now or timezone.now()) - timedelta(days=days)
    return {
        "id": log_id,
        "issuer_name": "C=XX, O=Example CA",
        "common_name": names[0],
        "name_value": "\n".join(names),
        "not_before": issued.strftime("%Y-%m-%dT%H:%M:%S"),
    }


def recorded(answers, dns):
    """Sources answering from dictionaries: question -> certificates, name -> records."""
    asked = []

    def ct(question):
        asked.append(question)
        return answers.get(question, [])

    def lookup(name, rdtype):
        return list(dns.get(name, {}).get(rdtype, []))

    return {"ct": ct, "lookup": lookup, "limit": 100, "pace": 0.0, "asked": asked}


def test_brands_are_the_registrable_verified_domains(member):
    _, organization, _ = member()
    verified_scope(organization, "example.com", kind=Scope.Kind.DOMAIN)
    verified_scope(organization, "shop.example.com", kind=Scope.Kind.DOMAIN)
    verified_scope(organization, "example.co.uk", kind=Scope.Kind.DOMAIN)
    verified_scope(organization, "192.0.2.0/24")
    Scope.objects.create(organization=organization, kind=Scope.Kind.DOMAIN, value="example.org")
    assert [brand.domain for brand, _ in services.brands(organization)] == [
        "example.co.uk",
        "example.com",
    ]


def test_questions_share_one_budget_and_rotate(member):
    _, organization, _ = member()
    verified_scope(organization, "example.com", kind=Scope.Kind.DOMAIN)
    verified_scope(organization, "saltmarsh.org", kind=Scope.Kind.DOMAIN)
    first = services.questions(organization, DATA, limit=12, week=0)
    second = services.questions(organization, DATA, limit=12, week=1)
    assert len(first) == len(second) == 12
    assert first[0][2] == "%example%"
    assert second[0][2] == "%saltmarsh%"
    assert {question for _, _, question in first} >= {"%example%", "%saltmarsh%"}
    assert services.questions(organization, DATA, limit=0, week=0) == []


def test_certificate_answers_are_read_into_lookalikes():
    now = timezone.now()
    answer = [
        certificate(1, "examp1e.test", "www.examp1e.test", days=40, now=now),
        certificate(2, "login.examp1e.test", days=2, now=now),
        certificate(3, "www.example.com", now=now),
        certificate(4, "counterexample.test", now=now),
        "not a certificate",
        {"name_value": "exampel.test", "not_before": "yesterday", "id": 5},
    ]
    seen = {}
    read = services.read_answer(
        answer, EXAMPLE, scope_id=1, own={"example.com"}, data=DATA, seen=seen
    )
    assert read == 6  # each name once per certificate
    assert set(seen) == {"examp1e.test", "exampel.test"}
    item = seen["examp1e.test"]
    assert item.names == {"examp1e.test", "www.examp1e.test", "login.examp1e.test"}
    assert item.certificates == {"1", "2"}
    assert item.newest_id == "2"
    assert seen["exampel.test"].newest_at is None


def test_collect_stops_when_the_logs_stop_answering(org):
    organization, _ = org
    pauses = []

    def failing(question):
        raise requests.ConnectionError("offline")

    seen, asked, read, errors = services.collect(
        organization, ct=failing, data=DATA, limit=10, week=0, pace=1.5, sleep=pauses.append
    )
    assert (seen, asked, read) == ({}, 3, 0)
    assert pauses == [1.5, 1.5]
    assert errors[-1].startswith("The certificate logs stopped answering")
    assert all("offline" not in error for error in errors)  # the type only, never details


def test_dns_facts_read_public_records_only():
    records = {
        "a.test": {
            "A": ["203.0.113.5", "10.0.0.1", "not an address"],
            "MX": [""],
            "TXT": ["v=spf1 -all", "other"],
        },
        "b.test": {"AAAA": ["2001:db8::5"], "MX": ["mx.b.test"], "TXT": ["v=spf1 include:x -all"]},
    }

    def lookup(name, rdtype):
        return records.get(name, {}).get(rdtype, [])

    quiet = services.dns_facts("a.test", lookup=lookup)
    assert quiet["addresses"] == ["203.0.113.5"]  # private addresses are not reported
    assert quiet["null_mx"]
    assert quiet["mx"] == []
    assert not quiet["sends_mail"]
    busy = services.dns_facts("b.test", lookup=lookup)
    assert busy["mx"] == ["mx.b.test"]
    assert busy["sends_mail"]


# --- The check -----------------------------------------------------------------------------------


def _by_name(organization):
    return {item.name: item for item in Lookalike.objects.filter(organization=organization)}


def test_training_check_finds_the_scenario_and_prioritises_it(training_org):
    organization, _ = training_org
    check = services.run_check(organization, trigger=LookalikeCheck.Trigger.TRAINING)
    assert check.finished_at
    assert not check.errors
    assert check.found == check.new == 5
    assert check.findings_opened == 4
    found = _by_name(organization)
    assert set(found) == {
        "examp1e.test",
        "example-login.test",
        "xn--exmple-4nf.test",
        "exampel.test",
        "example.net",
    }
    assert found["exampel.test"].status == Lookalike.Status.QUIET
    assert found["exampel.test"].finding is None
    priorities = {
        name: item.finding.priority for name, item in found.items() if item.finding is not None
    }
    assert priorities == {
        "examp1e.test": Finding.Priority.IMMEDIATE,  # mail and a fresh certificate
        "example-login.test": Finding.Priority.URGENT,  # an address and a fresh certificate
        "xn--exmple-4nf.test": Finding.Priority.PLANNED,
        "example.net": Finding.Priority.PLANNED,
    }
    phishing = found["examp1e.test"].finding
    assert phishing.asset.identifier == "example.com"
    assert phishing.title == "Look-alike domain: examp1e.test"
    idn = found["xn--exmple-4nf.test"]
    assert idn.finding.title == f"Look-alike domain: {idn.display} (xn--exmple-4nf.test)"
    assert idn.finding.change["text"].startswith(f"{idn.display} (xn--exmple-4nf.test) looks like")
    assert phishing.change["signals"] == {"mail": True, "address": True, "new_certificate": True}
    assert "examp1e.test looks like example.com" in phishing.change["text"]
    assert phishing.steps.count() == 3
    rules = [rule["rule"] for rule in phishing.decision["combinations"]]
    assert "lookalike-domain-ready-for-phishing" in rules
    assert AuditEvent.objects.filter(action="lookalikes.check").exists()


def test_recorded_check_runs_once_and_marks_documentation_names_harmless(training_org):
    organization, user = training_org
    assert training.record_training_check(organization, user)
    assert not training.record_training_check(organization, user)
    reserved = Lookalike.objects.get(organization=organization, name="example.net")
    assert reserved.status == Lookalike.Status.HARMLESS
    assert reserved.finding.status == Finding.Status.RESOLVED
    assert reserved.finding.resolution.startswith("Marked harmless by")


def test_a_second_check_changes_nothing_by_itself(training_org):
    organization, user = training_org
    training.record_training_check(organization, user)
    before = {name: (item.status, item.finding_id) for name, item in _by_name(organization).items()}
    later = timezone.now() + timedelta(days=7)
    check = services.run_check(organization, now=later)
    assert check.new == 0
    assert check.findings_opened == 0
    after = {name: (item.status, item.finding_id) for name, item in _by_name(organization).items()}
    assert after == before
    assert Finding.objects.filter(organization=organization).count() == 4


def test_a_harmless_lookalike_comes_back_with_a_new_certificate(org):
    organization, user = org
    now = timezone.now()
    dns = {"examp1e.test": {"NS": ["ns.test"], "A": ["203.0.113.66"]}}
    first = recorded({"examp1e.%": [certificate(1, "examp1e.test", days=60, now=now)]}, dns)
    services.run_check(organization, sources=first, now=now)
    lookalike = Lookalike.objects.get(organization=organization)
    services.decide(lookalike, status="harmless", user=user, note="A shop with our name")
    assert lookalike.finding.status == Finding.Status.RESOLVED
    services.run_check(organization, sources=first, now=now + timedelta(days=1))
    lookalike.refresh_from_db()
    assert lookalike.status == Lookalike.Status.HARMLESS  # the same certificate is no news
    renewed = recorded(
        {
            "examp1e.%": [
                certificate(1, "examp1e.test", days=60, now=now),
                certificate(2, "examp1e.test", days=1, now=now + timedelta(days=8)),
            ]
        },
        dns,
    )
    services.run_check(organization, sources=renewed, now=now + timedelta(days=8))
    lookalike.refresh_from_db()
    assert lookalike.status == Lookalike.Status.ACTIVE
    finding = lookalike.finding
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN
    assert finding.reopened_count == 1
    assert "then it got a new certificate" in finding.status_note
    assert finding.priority == Finding.Priority.URGENT
    assert AuditEvent.objects.filter(action="lookalike.reactivated").exists()


def test_a_lookalike_is_gone_after_two_empty_dns_checks(org):
    organization, _ = org
    now = timezone.now()
    answers = {"examp1e.%": [certificate(1, "examp1e.test", now=now)]}
    services.run_check(
        organization, sources=recorded(answers, {"examp1e.test": {"A": ["203.0.113.66"]}}), now=now
    )
    lookalike = Lookalike.objects.get(organization=organization)
    assert lookalike.status == Lookalike.Status.ACTIVE
    empty = recorded({}, {})
    services.run_check(organization, sources=empty, now=now + timedelta(days=7))
    lookalike.refresh_from_db()
    assert lookalike.status == Lookalike.Status.ACTIVE
    assert lookalike.dns_misses == 1
    services.run_check(organization, sources=empty, now=now + timedelta(days=14))
    lookalike.refresh_from_db()
    assert lookalike.status == Lookalike.Status.GONE
    lookalike.finding.refresh_from_db()
    assert lookalike.finding.status == Finding.Status.RESOLVED
    assert "taken down" in lookalike.finding.resolution


def test_a_lookalike_without_address_or_mail_is_watched(org):
    organization, _ = org
    now = timezone.now()
    answers = {"examp1e.%": [certificate(1, "examp1e.test", now=now)]}
    dns = {"examp1e.test": {"A": ["203.0.113.66"]}}
    services.run_check(organization, sources=recorded(answers, dns), now=now)
    parked = {"examp1e.test": {"NS": ["ns.parking.test"]}}
    services.run_check(organization, sources=recorded(answers, parked), now=now + timedelta(days=7))
    lookalike = Lookalike.objects.get(organization=organization)
    assert lookalike.status == Lookalike.Status.QUIET
    lookalike.finding.refresh_from_db()
    assert lookalike.finding.resolution == "It no longer has a web address or mail servers."


def test_dns_checks_have_a_budget_new_names_first(org, settings):
    organization, _ = org
    settings.LOOKALIKE_MAX_DNS_CHECKS = 1
    now = timezone.now()
    answers = {
        "examp1e.%": [certificate(1, "examp1e.test", now=now)],
        "exampel.%": [certificate(2, "exampel.test", now=now)],
    }
    check = services.run_check(organization, sources=recorded(answers, {}), now=now)
    assert check.dns_checked == 1
    checked = Lookalike.objects.filter(organization=organization, dns_checked_at__isnull=False)
    assert checked.count() == 1


def test_too_many_lookalikes_keep_the_newest(org, monkeypatch):
    organization, _ = org
    monkeypatch.setattr(services, "MAX_LOOKALIKES", 1)
    now = timezone.now()
    answers = {
        "examp1e.%": [certificate(1, "examp1e.test", days=50, now=now)],
        "exampel.%": [certificate(2, "exampel.test", days=1, now=now)],
    }
    check = services.run_check(organization, sources=recorded(answers, {}), now=now)
    assert check.found == 1
    assert list(Lookalike.objects.values_list("name", flat=True)) == ["exampel.test"]
    assert "left for the next check" in check.errors[0]


def test_a_failed_check_ends_with_its_error(org):
    organization, _ = org

    def broken(name, rdtype):
        raise RuntimeError("resolver crashed")

    answers = {"examp1e.%": [certificate(1, "examp1e.test")]}
    sources = {**recorded(answers, {}), "lookup": broken}
    with pytest.raises(RuntimeError):
        services.run_check(organization, sources=sources)
    check = LookalikeCheck.objects.get(organization=organization)
    assert check.finished_at is not None
    assert check.errors == ["The check failed; the next one starts again."]
    assert not services.running(organization).exists()


def test_a_training_check_never_opens_a_connection(training_org, monkeypatch):
    organization, _ = training_org

    def forbidden(*args, **kwargs):
        raise AssertionError("a training check tried to reach the network")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(requests, "get", forbidden)
    check = services.run_check(organization)
    assert check.found == 5
    assert not check.errors


# --- People's decisions --------------------------------------------------------------------------


def test_ours_closes_the_finding_and_stays_ours(org):
    organization, user = org
    now = timezone.now()
    answers = {"examp1e.%": [certificate(1, "examp1e.test", now=now)]}
    dns = {"examp1e.test": {"A": ["203.0.113.66"], "MX": ["mx.examp1e.test"]}}
    services.run_check(organization, sources=recorded(answers, dns), now=now)
    lookalike = Lookalike.objects.get(organization=organization)
    services.decide(lookalike, status="ours", user=user)
    assert lookalike.finding.status == Finding.Status.RESOLVED
    assert lookalike.finding.resolution == f"Marked as yours by {user.username}."
    newer = {"examp1e.%": [certificate(2, "examp1e.test", now=now + timedelta(days=9))]}
    services.run_check(organization, sources=recorded(newer, dns), now=now + timedelta(days=9))
    lookalike.refresh_from_db()
    assert lookalike.status == Lookalike.Status.OURS
    assert AuditEvent.objects.filter(action="lookalike.marked_ours", actor=user).exists()


def test_decisions_are_validated(org):
    organization, user = org
    lookalike = Lookalike.objects.create(
        organization=organization,
        name="examp1e.test",
        imitates="example.com",
        first_seen=timezone.now(),
        last_seen=timezone.now(),
    )
    with pytest.raises(ValidationError):
        services.decide(lookalike, status="harmless", user=user, note="short")
    with pytest.raises(ValidationError):
        services.decide(lookalike, status="gone", user=user)


def test_watching_again_reopens_the_finding(org):
    organization, user = org
    now = timezone.now()
    answers = {"examp1e.%": [certificate(1, "examp1e.test", now=now)]}
    dns = {"examp1e.test": {"A": ["203.0.113.66"]}}
    services.run_check(organization, sources=recorded(answers, dns), now=now)
    lookalike = Lookalike.objects.get(organization=organization)
    services.decide(lookalike, status="harmless", user=user, note="A partner's test domain")
    services.watch_again(lookalike, user=user)
    lookalike.refresh_from_db()
    assert lookalike.status == Lookalike.Status.ACTIVE
    assert lookalike.finding.status == Finding.Status.OPEN
    assert AuditEvent.objects.filter(action="lookalike.watched_again").exists()
    services.watch_again(lookalike, user=user)  # nothing to undo
    assert AuditEvent.objects.filter(action="lookalike.watched_again").count() == 1


# --- Pages ---------------------------------------------------------------------------------------


@pytest.fixture
def checked(training_org):
    organization, user = training_org
    training.record_training_check(organization, user)
    return organization, user


def test_pages_show_the_lookalikes_to_members_only(client, checked, make_user, member):
    organization, user = checked
    client.force_login(user)
    page = client.get(reverse("lookalikes:list", args=[organization.slug])).content.decode()
    assert "examp1e.test" in page
    assert "Immediate" in page
    assert "Look-alike domains" in page
    watching = client.get(
        reverse("lookalikes:list", args=[organization.slug]), {"show": "watching"}
    ).content.decode()
    assert "exampel.test" in watching
    decided = client.get(
        reverse("lookalikes:list", args=[organization.slug]), {"show": "decided"}
    ).content.decode()
    assert "example.net" in decided
    gone = client.get(reverse("lookalikes:list", args=[organization.slug]), {"show": "gone"})
    assert "No look-alike has disappeared yet" in gone.content.decode()
    lookalike = Lookalike.objects.get(organization=organization, name="xn--exmple-4nf.test")
    detail = client.get(
        reverse("lookalikes:detail", args=[organization.slug, lookalike.pk])
    ).content.decode()
    assert "ex\u0430mple.test" in detail
    assert "Cyrillic letter" in detail
    assert "Prepare a takedown request" in detail
    stranger, other, _ = member()
    client.force_login(stranger)
    assert client.get(reverse("lookalikes:list", args=[organization.slug])).status_code == 404
    assert (
        client.get(reverse("lookalikes:detail", args=[other.slug, lookalike.pk])).status_code == 404
    )


def test_a_viewer_reads_but_does_not_act(client, checked, make_user):
    organization, _ = checked
    viewer = make_user()
    Membership.objects.create(user=viewer, organization=organization, role=Membership.Role.VIEWER)
    client.force_login(viewer)
    lookalike = Lookalike.objects.get(organization=organization, name="examp1e.test")
    page = client.get(reverse("lookalikes:detail", args=[organization.slug, lookalike.pk]))
    assert page.status_code == 200
    assert "It's ours" not in page.content.decode()
    for name in ("check",):
        assert (
            client.post(reverse(f"lookalikes:{name}", args=[organization.slug])).status_code == 403
        )
    for name in ("decide", "watch"):
        url = reverse(f"lookalikes:{name}", args=[organization.slug, lookalike.pk])
        assert client.post(url, {"status": "ours"}).status_code == 403
    url = reverse("lookalikes:takedown", args=[organization.slug, lookalike.pk])
    assert client.get(url).status_code == 403


def test_check_now_runs_a_check(client, training_org):
    organization, user = training_org
    client.force_login(user)
    response = client.post(reverse("lookalikes:check", args=[organization.slug]))
    assert response.status_code == 302
    check = LookalikeCheck.objects.get(organization=organization)
    assert check.trigger == LookalikeCheck.Trigger.MANUAL
    assert check.started_by == user
    assert check.finished_at
    assert check.found == 5
    page = client.get(reverse("lookalikes:list", args=[organization.slug])).content.decode()
    assert "Recent checks" in page


def test_check_now_needs_a_verified_domain_and_one_check_at_a_time(client, member):
    user, organization, _ = member()
    client.force_login(user)
    client.post(reverse("lookalikes:check", args=[organization.slug]))
    assert not LookalikeCheck.objects.exists()
    page = client.get(reverse("lookalikes:list", args=[organization.slug])).content.decode()
    assert "Verify a domain first" in page
    verified_scope(organization, "example.com", kind=Scope.Kind.DOMAIN)
    LookalikeCheck.objects.create(organization=organization, trigger="manual")
    client.post(reverse("lookalikes:check", args=[organization.slug]))
    assert LookalikeCheck.objects.count() == 1


def test_decisions_from_the_page(client, checked):
    organization, user = checked
    client.force_login(user)
    lookalike = Lookalike.objects.get(organization=organization, name="example-login.test")
    url = reverse("lookalikes:decide", args=[organization.slug, lookalike.pk])
    page = client.post(url, {"status": "harmless", "note": "no"}, follow=True).content.decode()
    assert "Say in a few words why it is harmless." in page
    page = client.post(
        url, {"status": "harmless", "note": "Our partner runs it"}, follow=True
    ).content.decode()
    assert "is marked harmless" in page
    assert "Our partner runs it" in page
    client.post(reverse("lookalikes:watch", args=[organization.slug, lookalike.pk]))
    lookalike.refresh_from_db()
    assert lookalike.status == Lookalike.Status.ACTIVE
    page = client.post(url, {"status": "ours"}, follow=True).content.decode()
    assert "is marked as yours" in page


def test_takedown_contacts_come_from_registries_only(client, checked, monkeypatch):
    organization, user = checked
    client.force_login(user)
    lookalike = Lookalike.objects.get(organization=organization, name="examp1e.test")
    page = client.get(
        reverse("lookalikes:takedown", args=[organization.slug, lookalike.pk])
    ).content.decode()
    assert "abuse@registrar.example.org" in page
    assert "abuse@hosting.example.net" in page
    assert f"finding={lookalike.finding_id}" in page
    assert AuditEvent.objects.filter(action="lookalike.takedown_contacts").exists()
    # From the finding page, the notice button leads here too.
    finding_page = client.get(
        reverse("remediation:detail", args=[organization.slug, lookalike.finding_id])
    ).content.decode()
    assert "Prepare a takedown request" in finding_page
    lookup = client.get(reverse("notices:contacts", args=[organization.slug, lookalike.finding_id]))
    assert lookup.url == reverse("lookalikes:takedown", args=[organization.slug, lookalike.pk])
    # A look-alike that needs no attention gets no takedown request.
    watched = Lookalike.objects.get(organization=organization, name="exampel.test")
    response = client.get(reverse("lookalikes:takedown", args=[organization.slug, watched.pk]))
    assert response.status_code == 302


def test_takedown_contacts_for_real_organizations_use_rdap(client, org, monkeypatch):
    organization, user = org
    now = timezone.now()
    answers = {"examp1e.%": [certificate(1, "examp1e.test", now=now)]}
    dns = {"examp1e.test": {"A": ["203.0.113.66"]}}
    services.run_check(organization, sources=recorded(answers, dns), now=now)
    lookalike = Lookalike.objects.get(organization=organization)
    calls = []

    def fake(domain, addresses):
        calls.append((domain, list(addresses)))
        return []

    monkeypatch.setattr(contacts, "takedown_contacts", fake)
    client.force_login(user)
    page = client.get(
        reverse("lookalikes:takedown", args=[organization.slug, lookalike.pk])
    ).content.decode()
    assert calls == [("examp1e.test", ["203.0.113.66"])]
    assert "Enter a contact by hand" in page


def test_rdap_finds_the_registrar_and_the_host():
    bootstrap = {"services": [[["test"], ["https://rdap.example.org/test/"]]]}
    ip_bootstrap = {"services": [[["203.0.113.0/24"], ["https://rdap.example.net/"]]]}
    domain_record = {
        "entities": [
            {
                "roles": ["registrar"],
                "handle": "9999",
                "entities": [
                    {
                        "roles": ["abuse"],
                        "vcardArray": ["vcard", [["email", {}, "text", "abuse@registrar.example"]]],
                    }
                ],
            }
        ]
    }
    ip_record = {
        "entities": [
            {
                "roles": ["abuse"],
                "handle": "HOST-1",
                "vcardArray": ["vcard", [["email", {}, "text", "abuse@host.example"]]],
            }
        ]
    }

    def fetch(url):
        return {
            "https://data.iana.org/rdap/dns.json": bootstrap,
            "https://data.iana.org/rdap/ipv4.json": ip_bootstrap,
            "https://rdap.example.org/test/domain/examp1e.test": domain_record,
            "https://rdap.example.net/ip/203.0.113.66": ip_record,
        }[url]

    found = contacts.takedown_contacts("examp1e.test", ["203.0.113.66"], fetch=fetch)
    assert [contact.email for contact in found] == ["abuse@registrar.example", "abuse@host.example"]
    assert found[0].note == "The registrar can suspend the domain."
    assert "domain/examp1e.test" in found[0].detail

    def offline(url):
        raise requests.ConnectionError("offline")

    from django.core.cache import cache

    cache.clear()
    assert contacts.takedown_contacts("examp1e.test", fetch=offline) == []
    assert contacts.rdap_domain_base_url("examp1e.invalid", fetch=fetch) is None


def test_training_contact_lookups_never_leave(client, training_org, monkeypatch):
    organization, user = training_org
    from inventory.importers import Row
    from inventory.services import run_import

    run_import(
        organization,
        [Row(ip="192.0.2.10", port=502, protocol="modbus", observed_at=timezone.now())],
        source="inventory",
    )
    finding = Finding.objects.get(organization=organization)

    def forbidden(**kwargs):
        raise AssertionError("training lookups must not reach the network")

    monkeypatch.setattr(contacts, "discover", forbidden)
    client.force_login(user)
    page = client.get(reverse("notices:contacts", args=[organization.slug, finding.pk]))
    assert "abuse@isp.example.net" in page.content.decode()


# --- Takedown requests ---------------------------------------------------------------------------


def test_takedown_requests_follow_the_two_person_workflow(client, checked, make_user):
    organization, author = checked
    approver = make_user()
    Membership.objects.create(user=approver, organization=organization, role="admin")
    lookalike = Lookalike.objects.get(organization=organization, name="examp1e.test")
    client.force_login(author)
    form = client.get(
        reverse("notices:new", args=[organization.slug]), {"finding": lookalike.finding_id}
    ).content.decode()
    assert 'value="TLP:CLEAR" selected' in form
    assert "<h1>New takedown request</h1>" in form
    unfinished = client.post(
        reverse("notices:new", args=[organization.slug]),
        {"findings": [lookalike.finding_id, "not-a-number"], "tlp": "TLP:CLEAR"},
    )
    assert unfinished.status_code == 200  # the recipient is missing: the form comes back
    assert "<h1>New takedown request</h1>" in unfinished.content.decode()
    notice = workflow.create_draft(
        organization,
        findings=[lookalike.finding],
        recipient_email="abuse@registrar.example.org",
        contact_source=Notice.ContactSource.RDAP_ABUSE,
        tlp=Notice.Tlp.CLEAR,
        user=author,
    )
    assert notice.kind == Notice.Kind.TAKEDOWN
    assert notice.subject.startswith("[TLP:CLEAR] Takedown request EXP-")
    assert "1 domain imitating example.com" in notice.subject
    assert "examp1e.test" in notice.body
    assert "by C=XX, O=Example Trust Services, CN=Example TLS CA 2026." in notice.body
    assert "crt.sh" not in notice.body  # training log ids are not real certificate log entries
    assert "We have not visited, tested or contacted" in notice.body
    assert "Mail servers: mail.examp1e.test" in notice.body
    assert mail.outbox == []  # a draft goes nowhere
    workflow.submit(notice, user=author)
    with pytest.raises(PermissionDenied):
        workflow.approve(notice, approver=author)
    workflow.approve(notice, approver=approver)
    workflow.send(notice, user=approver)
    assert len(mail.outbox) == 1
    assert mail.outbox[0].to == ["abuse@registrar.example.org"]


def test_takedown_requests_hold_lookalikes_only(checked):
    organization, author = checked
    from inventory.importers import Row
    from inventory.services import run_import

    run_import(
        organization,
        [Row(ip="192.0.2.10", port=502, protocol="modbus", observed_at=timezone.now())],
        source="inventory",
    )
    exposure = Finding.objects.exclude(fingerprint_id__startswith="change:").get(
        organization=organization
    )
    lookalike = Lookalike.objects.get(organization=organization, name="examp1e.test")
    with pytest.raises(ValidationError, match="look-alike domains only"):
        workflow.create_draft(
            organization,
            findings=[exposure, lookalike.finding],
            recipient_email="abuse@registrar.example.org",
            contact_source=Notice.ContactSource.MANUAL,
            user=author,
        )


# --- Monitoring, tasks and local mode ------------------------------------------------------------


def test_weekly_monitoring_includes_the_check(training_org):
    from monitoring import services as monitoring

    organization, _ = training_org
    run = MonitoringRun.objects.create(organization=organization, trigger="schedule")
    monitoring.run(run)
    check = LookalikeCheck.objects.get(organization=organization)
    assert check.trigger == LookalikeCheck.Trigger.SCHEDULE
    run.refresh_from_db()
    assert run.findings_opened >= 4


def test_monitoring_survives_a_failed_or_running_check(training_org, monkeypatch):
    from monitoring import services as monitoring

    organization, _ = training_org

    def broken(*args, **kwargs):
        raise RuntimeError("broken")

    monkeypatch.setattr(services, "run_check", broken)
    run = monitoring.run(MonitoringRun.objects.create(organization=organization, trigger="manual"))
    assert "The look-alike domain check failed." in run.errors
    LookalikeCheck.objects.create(organization=organization, trigger="manual")
    run = monitoring.run(MonitoringRun.objects.create(organization=organization, trigger="manual"))
    assert any("already running" in error for error in run.errors)


def test_the_task_handles_missing_and_failing_checks(training_org, monkeypatch):
    organization, _ = training_org
    assert tasks.check_organization(0) == "missing"
    assert tasks.check_organization(organization.pk) == "5 look-alikes, 5 new"

    def broken(*args, **kwargs):
        raise RuntimeError("broken")

    monkeypatch.setattr(services, "run_check", broken)
    assert tasks.check_organization(organization.pk) == "failed"


def test_local_mode_adds_the_lookalikes_once(training_org):
    from core import local_mode
    from inventory.management.commands.load_training_data import DEFAULT_NAMES

    organization, user = training_org
    organization.name = DEFAULT_NAMES["logistics"]
    organization.save(update_fields=["name"])
    local_mode._add_lookalikes(user)
    local_mode._add_lookalikes(user)
    assert LookalikeCheck.objects.filter(organization=organization).count() == 1
    LookalikeCheck.objects.create(organization=organization, trigger="manual")
    local_mode._end_interrupted_jobs()
    assert not LookalikeCheck.objects.filter(finished_at__isnull=True).exists()


def test_findings_map_to_threat_identification(checked):
    from reports.frameworks import for_finding

    organization, _ = checked
    lookalike = Lookalike.objects.get(organization=organization, name="examp1e.test")
    mapping = for_finding(lookalike.finding)
    assert [item["code"] for item in mapping["csf"]] == ["ID.RA-03"]
    assert [item["number"] for item in mapping["cis"]] == [9]


def test_notice_items_describe_the_evidence(checked):
    organization, _ = checked
    lookalike = Lookalike.objects.get(organization=organization, name="examp1e.test")
    item = findings.notice_item(lookalike.finding)
    assert item["certificate"]["url"] == ""  # training data: no link to the real log
    assert item["certificate"]["issuer"].startswith("C=XX, O=Example Trust Services")
    assert item["addresses"] == ["203.0.113.66"]
    other = Finding.objects.exclude(fingerprint_id__startswith="change:lookalike").first()
    assert other is None or findings.notice_item(other) is None


def test_real_certificates_link_to_the_log_and_foreign_letters_are_marked(org):
    organization, _ = org
    cyrillic_a = chr(0x430)
    lookalike = Lookalike.objects.create(
        organization=organization,
        name="xn--exmple-4nf.test",
        display=f"ex{cyrillic_a}mple.test",
        imitates="example.com",
        newest_certificate_id="9100003",
        first_seen=timezone.now(),
        last_seen=timezone.now(),
    )
    assert lookalike.certificate_url == "https://crt.sh/?id=9100003"
    assert lookalike.display_parts == [("ex", False), (cyrillic_a, True), ("mple.test", False)]
    lookalike.newest_certificate_id = "not-a-log-id"
    assert lookalike.certificate_url == ""
    plain = Lookalike(organization=organization, name="examp1e.test")
    assert plain.display_parts == [("examp1e.test", False)]
    assert findings.title_name(plain) == "examp1e.test"


def test_notice_pages_name_takedown_requests(client, checked):
    organization, user = checked
    lookalike = Lookalike.objects.get(organization=organization, name="examp1e.test")
    notice = workflow.create_draft(
        organization,
        findings=[lookalike.finding],
        recipient_email="abuse@registrar.example.org",
        contact_source=Notice.ContactSource.RDAP_ABUSE,
        tlp=Notice.Tlp.CLEAR,
        user=user,
    )
    client.force_login(user)
    listing = client.get(reverse("notices:list", args=[organization.slug])).content.decode()
    assert "Takedown request" in listing
    detail = client.get(
        reverse("notices:detail", args=[organization.slug, notice.pk])
    ).content.decode()
    assert f"Takedown request {notice.reference}" in detail
    blank = client.get(reverse("notices:new", args=[organization.slug])).content.decode()
    assert "<h1>New warning</h1>" in blank
