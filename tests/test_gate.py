"""The question before touching: the rules of the guard, for other programs (ADR 0030)."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime, time, timedelta
from pathlib import Path

import pytest
from django.core.exceptions import ValidationError
from django.urls import reverse
from django.utils import timezone

from api import pinkward_mcp
from api.models import ApiToken
from core import audit_chain, signatures
from core.models import AuditEvent
from gate import check_scope, services
from gate.models import NeverTouch
from inventory.models import Asset
from orgs.models import Membership, Organization
from receipts import check_receipt
from receipts.services import public_keys
from tests.test_api import Recorded, ask, code, issue, use
from tests.test_validation import _service, new_run, org_setup, sign  # noqa: F401  (fixture)
from validation import egress
from validation.models import Level, Probe, TestingControl, TestingPolicy

pytestmark = pytest.mark.django_db

INSIDE = "192.0.2.10"


@pytest.fixture
def org(org_setup):  # noqa: F811
    admin, org, network, domain = org_setup
    org.admin, org.network, org.domain = admin, network, domain
    sign(network, admin, Level.NON_INTRUSIVE)
    sign(domain, admin, Level.NON_INTRUSIVE)
    return org


@pytest.fixture(autouse=True)
def answers(monkeypatch):
    """What each name answers. Asking for any other one fails the test."""
    names = {}
    monkeypatch.setattr(
        services.ask,
        "__kwdefaults__",
        {**services.ask.__kwdefaults__, "resolver": lambda name: names[name]},
    )
    return names


@pytest.fixture
def pass_(org):
    return issue(org, ["guard:check"])[1]


def question(client, text, target=INSIDE, port=443, action="http_read", **extra):
    body = json.dumps({"target": target, "port": port, "action": action, **extra})
    return ask(client, text, "check", "post", data=body, content_type="application/json")


def refused(client, text, *args, **kwargs):
    response = question(client, text, *args, **kwargs)
    assert response.status_code == 200
    answer = response.json()
    assert answer["allowed"] is False
    assert answer["addresses"] == []
    return answer["reason"]


# --- The answer ----------------------------------------------------------------------------------


def test_yes_inside_the_signed_rules_and_it_is_written_down(client, org, pass_):
    answer = question(client, pass_).json()
    assert answer["allowed"] is True
    assert (answer["addresses"], answer["scope"]) == ([INSIDE], "192.0.2.0/24")
    event = AuditEvent.objects.get(action="gate.checked")
    assert event.organization_id == org.pk
    assert (event.details["asked"], event.details["allowed"]) == (INSIDE, True)
    assert audit_chain.verify(audit_chain.chain_for(org.pk)).ok
    assert not Probe.objects.exists()  # it never connects


def test_no_answer_leaves_if_it_cannot_be_written_down(client, pass_, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("no disk")

    monkeypatch.setattr(services, "record", broken)
    client.raise_request_exception = False
    assert question(client, pass_).status_code == 500


@pytest.mark.parametrize(
    ("target", "words"),
    [
        ("198.51.100.1", "did not prove"),
        ("10.0.0.1", "not an address of the internet"),
        ("169.254.169.254", "not an address of the internet"),
        ("other.example.org", "did not prove this name"),
        ("example.com.evil.example", "did not prove this name"),
        ("notexample.com", "did not prove this name"),
        # The same system, or another one, in a strange spelling.
        ("192.0.2.010", "Give only"),
        ("3221225994", "Give only"),
        ("0xc000020a", "Give only"),
        ("192.0.2.0x0a", "Give only"),
        ("192.0.522", "Give only"),
        ("::ffff:192.0.2.10", "normal"),
        ("2001:DB8::1", "normal"),
        ("2001:db8:0:0::1", "normal"),
        ("fe80::1%eth0", "normal"),
        ("[2001:db8::1]", "Give only"),
        (" 192.0.2.10", "Give only"),
        ("192.0.2.10\n", "Give only"),
        ("WWW.example.com", "Give only"),
        ("www.example.com.", "Give only"),
        ("www.ex\u0430mple.com", "Give only"),
        # Something else that takes the program to another place.
        ("https://www.example.com", "Give only"),
        ("www.example.com@evil.example", "Give only"),
        ("www.example.com:8443", "Give only"),
        ("192.0.2.0/24", "Give only"),
        ("", "Give only"),
    ],
)
def test_no_to_what_is_not_theirs_or_is_written_in_a_strange_way(client, pass_, target, words):
    assert words in refused(client, pass_, target)


@pytest.mark.parametrize("action", ["exploit", "brute_force", "simulation", "3", "", "CONNECT"])
def test_level_3_and_anything_else_is_never_a_yes(client, org, pass_, member, action):
    second, _, _ = member(org=org)
    sign(org.network, org.admin, Level.SIMULATION, approved_by=second)
    assert "Only these" in refused(client, pass_, action=action)
    assert max(check_scope.ACTIONS.values()) == check_scope.HIGHEST == Level.NON_INTRUSIVE


def test_the_level_of_the_rules_counts(client, org, pass_):
    sign(org.network, org.admin, Level.SAFE_ACTIVE)
    assert question(client, pass_).json()["allowed"]
    assert "do not allow this action" in refused(client, pass_, action="http_check")


def test_rules_nobody_signed_or_changed_later_allow_nothing(client, org, pass_):
    TestingPolicy.objects.filter(scope=org.network).update(max_probes_per_minute=600)
    assert "changed after" in refused(client, pass_)
    TestingPolicy.objects.filter(scope=org.network).delete()
    assert "signed rules do not" in refused(client, pass_)


def test_a_scope_whose_proof_ran_out_is_not_theirs(client, org, pass_):
    org.scopes.update(verified_until=timezone.now() - timedelta(minutes=1))
    assert "did not prove" in refused(client, pass_)


def test_hours_rate_and_emergency_stop(client, org, pass_, settings):
    noon = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    sign(org.network, org.admin, window_start=time(22), window_end=time(6))
    asked = {"target": INSIDE, "port": 22, "action": "connect", "token": ApiToken.objects.get()}
    assert "hours" in services.ask(org, **asked, now=noon)["reason"]
    assert services.ask(org, **asked, now=noon.replace(hour=23))["allowed"]
    sign(org.network, org.admin, max_probes_per_minute=3)
    assert [question(client, pass_).json()["allowed"] for _ in range(3)] == [True, True, False]
    # The same count as our own tests: together they never go over what was signed.
    guard = egress.EgressGuard(new_run(org.network, org.admin))
    with pytest.raises(egress.EgressDenied, match="rate"):
        guard.authorize(INSIDE, 443, level=1, action="tcp")
    TestingControl.objects.create(organization=org, stopped=True)
    assert "stopped" in refused(client, pass_)
    TestingControl.objects.all().delete()
    settings.ACTIVE_TESTING_ENABLED = False
    assert "stopped" in refused(client, pass_)


def test_equipment_that_keeps_people_safe(client, org, pass_):
    assert "keeps people safe" in refused(client, pass_, port=502, action="connect")
    # Another port of the same system is a no too.
    _service(org, org.network, INSIDE, 443, criticality=Asset.Criticality.SAFETY)
    assert "keeps people safe" in refused(client, pass_, port=80)
    assert question(client, pass_, "192.0.2.11").json()["allowed"]


# --- Names ---------------------------------------------------------------------------------------


def test_a_name_is_allowed_with_the_addresses_it_was_checked_with(client, pass_, answers):
    answers["www.example.com"] = ["198.51.100.7"]
    answer = question(client, pass_, "www.example.com").json()
    assert (answer["allowed"], answer["addresses"]) == (True, ["198.51.100.7"])
    # On a shared server only the web of that name is theirs.
    assert "did not prove" in refused(client, pass_, "www.example.com", 22, "connect")
    assert "did not prove" in refused(client, pass_, "www.example.com", 8443)


@pytest.mark.parametrize(
    ("found", "words"),
    [
        (["10.0.0.5"], "not an address of the internet"),
        ([INSIDE, "127.0.0.1"], "not an address of the internet"),
        (["::ffff:10.0.0.5"], "normal"),
        ([], "no address"),
        ([f"192.0.2.{n}" for n in range(9)], "too many"),
    ],
)
def test_a_name_that_leads_somewhere_else(client, pass_, answers, found, words):
    answers["www.example.com"] = found
    assert words in refused(client, pass_, "www.example.com")


def test_a_name_is_looked_up_once_so_it_cannot_change_in_between(client, pass_, monkeypatch):
    times = []

    def flip(name):
        times.append(name)
        return [INSIDE] if len(times) == 1 else ["10.0.0.5"]

    monkeypatch.setitem(services.ask.__kwdefaults__, "resolver", flip)
    assert question(client, pass_, "www.example.com").json()["addresses"] == [INSIDE]
    assert times == ["www.example.com"]


# --- Never touch ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("entry", "target"),
    [
        ("192.0.2.10/32", INSIDE),
        ("192.0.2.0/28", INSIDE),
        ("example.com", "www.example.com"),
        ("www.example.com", "www.example.com"),
        ("198.51.100.7/32", "www.example.com"),  # by the address behind the name
    ],
)
def test_the_never_list_wins(client, org, pass_, answers, entry, target):
    answers["www.example.com"] = ["198.51.100.7"]
    assert question(client, pass_, target).json()["allowed"]
    NeverTouch.objects.create(organization=org, entries=[entry])
    assert "never to touch" in refused(client, pass_, target)


def test_the_list_on_the_page(client, org):
    client.force_login(org.admin)
    page = reverse("gate:never", args=[org.slug])
    client.post(page, {"entries": "192.0.2.77\n\n  WWW.Example.com \n192.0.2.77/32"})
    assert services.never_entries(org) == ["192.0.2.77/32", "www.example.com"]
    assert AuditEvent.objects.filter(action="gate.never_changed").count() == 1
    response = client.post(page, {"entries": "<b>not a name</b>"})
    assert "is not an address" in response.content.decode()
    assert len(services.never_entries(org)) == 2


# --- Who may ask ---------------------------------------------------------------------------------


def test_a_pass_for_reading_cannot_ask_and_the_other_way_round(client, org, pass_):
    _, reading = issue(org)
    assert code(question(client, reading)) == (403, "not_allowed")
    assert code(ask(client, pass_, "findings")) == (403, "not_allowed")


def test_a_pass_only_answers_for_its_own_organization(client, org, member):
    admin, other, _ = member(name="Quayside Freight")
    other.admin = admin
    _, text = issue(other, ["guard:check"])
    assert "did not prove" in refused(client, text)
    assert not AuditEvent.objects.filter(organization=org, action="gate.checked").exists()


def test_an_ended_pass_or_one_whose_maker_left_gets_no_answer(client, org, pass_):
    Membership.objects.filter(user=org.admin).delete()
    assert code(question(client, pass_)) == (401, "no_owner")
    ApiToken.objects.update(revoked_at=timezone.now())
    assert code(question(client, pass_)) == (401, "revoked")
    assert not AuditEvent.objects.filter(action="gate.checked").exists()


GOOD = {"target": INSIDE, "port": 443, "action": "connect"}


@pytest.mark.parametrize(
    ("body", "status"),
    [
        (b"", 400),
        (b"[]", 400),
        (b"\xff", 400),
        (b"[" * 4000, 400),
        (b'{"target":"192.0.2.10","target":"198.51.100.1","port":443,"action":"connect"}', 400),
        (json.dumps({**GOOD, "port": "443"}).encode(), 400),
        (json.dumps({**GOOD, "port": True}).encode(), 400),
        (json.dumps({**GOOD, "port": 0}).encode(), 400),
        (json.dumps({**GOOD, "port": 65536}).encode(), 400),
        (json.dumps({**GOOD, "level": 0}).encode(), 400),
        (json.dumps({**GOOD, "target": ["192.0.2.10"]}).encode(), 400),
        (json.dumps({**GOOD, "target": "a" * 5000}).encode(), 413),
        (b" " * 3_000_000, 413),
    ],
)
def test_broken_or_huge_questions(client, pass_, body, status):
    response = ask(client, pass_, "check", "post", data=body, content_type="application/json")
    assert response.status_code == status
    assert not AuditEvent.objects.filter(action="gate.checked").exists()


def test_the_tool_of_an_ai_program(client, pass_):
    server = pinkward_mcp.Server(Recorded(client, pass_))
    yes = use(server, "check_target", target=INSIDE, port=443, action="connect")
    assert yes["structuredContent"]["allowed"] is True
    no = use(server, "check_target", target="198.51.100.1", port=443, action="connect")
    assert no["structuredContent"]["allowed"] is False
    assert use(server, "check_target", target=INSIDE, port=443, action="exploit")["isError"]
    assert use(server, "list_problems")["isError"]


# --- The same rules as the guard -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("ip", "port", "level", "action", "name", "protected"),
    [
        (INSIDE, 22, 1, "tcp", "", False),
        (INSIDE, 22, 3, "tcp", "", False),
        (INSIDE, 502, 1, "tcp", "", True),
        ("198.51.100.7", 443, 1, "http", "www.example.com", False),
        ("198.51.100.7", 22, 1, "tcp", "www.example.com", False),
        ("198.51.100.9", 443, 1, "http", "www.example.com", False),
        ("10.0.0.1", 22, 1, "tcp", "", False),
        ("example.com", 22, 1, "tcp", "", False),
    ],
)
def test_the_guard_and_the_rules_alone_say_the_same(org, ip, port, level, action, name, protected):
    def result(asks):
        try:
            grant = asks(ip, port, level=level, action=action, hostname=name, protected=protected)
        except egress.EgressDenied as refusal:
            return type(refusal), str(refusal)
        return grant.ip, grant.port, grant.hostname, grant.scope.pk

    def resolver(_name):
        return ["198.51.100.7"]

    run = new_run(org.network, org.admin)
    alone = result(egress.Decider(org, resolver=resolver).decide)
    assert not Probe.objects.exists()
    assert result(egress.EgressGuard(run, resolver=resolver).authorize) == alone
    # The guard, and only the guard, writes a refusal down, with the same words.
    details = [p.detail.split(":")[0] for p in Probe.objects.filter(run=run)]
    assert details == ([alone[1]] if len(alone) == 2 else [])


# --- The signed file -----------------------------------------------------------------------------


def opened(text):
    keys = check_receipt.read_keys(json.dumps(public_keys()).encode())
    return check_scope.read_scope(text.encode(), keys)


def offline(said, target=INSIDE, port=443, action="http_read", **extra):
    try:
        return "yes: " + check_scope.decide(said, target, port, action, **extra)
    except check_scope.No as no:
        return str(no)


def test_the_file_answers_like_the_platform(org, monkeypatch):
    NeverTouch.objects.create(organization=org, entries=["192.0.2.99/32", "old.example.com"])
    _service(org, org.network, "192.0.2.50", 443, criticality=Asset.Criticality.SAFETY)
    sign(org.domain, org.admin, window_start=time(22), window_end=time(6))
    said = opened(services.make_file(org, days=7, user=org.admin))
    assert offline(said).startswith("yes: Inside 192.0.2.0/24")
    assert "outside what" in offline(said, "198.51.100.1")
    assert "Only these" in offline(said, action="exploit")
    assert "never" in offline(said, "192.0.2.99")
    assert "never" in offline(said, "192.0.2.50")
    assert "keeps people safe" in offline(said, port=502)
    assert "normal" in offline(said, "::ffff:192.0.2.10")
    assert "--address" in offline(said, "www.example.com")
    night = timezone.now().replace(hour=23) + timedelta(days=1)
    web = {"address": "198.51.100.7", "now": night}
    assert "outside what" in offline(said, "www.example.com", **web)  # not a public address
    monkeypatch.setattr(check_scope, "_public", lambda address: True)
    assert offline(said, "www.example.com", **web).startswith("yes")
    assert "hours" in offline(said, "www.example.com", **{**web, "now": night.replace(hour=12)})
    assert "outside what" in offline(said, "www.example.com", 22, "connect", **web)
    assert "never" in offline(said, "old.example.com", **web)
    assert "never" in offline(said, "www.example.com", **{**web, "address": "192.0.2.99"})
    for days in (-1, 8):
        assert "dates" in offline(said, now=timezone.now() + timedelta(days=days))


def test_the_file_never_goes_past_level_2_or_past_the_proof(org, member):
    second, _, _ = member(org=org)
    sign(org.network, org.admin, Level.SIMULATION, approved_by=second)
    org.network.verified_until = timezone.now() + timedelta(days=1)
    org.network.save()
    said = opened(services.make_file(org, days=7, user=org.admin))
    row = next(scope for scope in said["scopes"] if scope["kind"] == "cidr")
    assert row["level"] == 2
    assert "dates" in offline(said, now=timezone.now() + timedelta(days=2))


def test_a_changed_file_or_another_kind_of_file_is_refused(org):
    text = services.make_file(org, days=1, user=org.admin)
    envelope = json.loads(text)
    flipped = envelope["payload"].replace("A", "B", 1)
    with pytest.raises(check_receipt.NotValid):
        opened(json.dumps({**envelope, "payload": flipped}))
    receipt = signatures.envelope(check_receipt.PAYLOAD_TYPE, {"format": check_scope.FORMAT})
    with pytest.raises(check_receipt.NotValid, match="not a Pinkward scope file"):
        opened(receipt)
    keys = check_receipt.read_keys(json.dumps(public_keys()).encode())
    with pytest.raises(check_receipt.NotValid, match="not a Pinkward receipt"):
        check_receipt.check(text.encode(), keys)


def test_no_file_without_signed_rules_when_stopped_or_in_training(org):
    TestingControl.objects.create(organization=org, stopped=True)
    with pytest.raises(ValidationError, match="stopped"):
        services.make_file(org, days=1, user=org.admin)
    TestingControl.objects.all().delete()
    TestingPolicy.objects.all().delete()
    with pytest.raises(ValidationError, match="Sign the rules"):
        services.make_file(org, days=1, user=org.admin)
    org.is_training = True
    with pytest.raises(ValidationError, match="training"):
        services.make_file(org, days=1, user=org.admin)


def test_the_programs_work_alone_as_downloaded(client, org, tmp_path):
    """The two files from the page, in an empty folder, without this project."""
    for name in ("scope_script", "receipt_script"):
        response = client.get(reverse(name))
        file = response["Content-Disposition"].split('"')[1]
        (tmp_path / file).write_bytes(response.content)
    (tmp_path / "scope.json").write_text(services.make_file(org, days=1, user=org.admin))
    (tmp_path / "keys.json").write_bytes(client.get(reverse("receipt_keys_json")).content)

    def run(*arguments):
        return subprocess.run(  # noqa: S603
            [sys.executable, "check_scope.py", "scope.json", "keys.json", *arguments],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=False,
        )

    yes = run(INSIDE, "443", "connect")
    assert (yes.returncode, yes.stdout[:4]) == (0, "YES,")
    no = run("198.51.100.1", "443", "connect")
    assert (no.returncode, no.stdout[:3]) == (1, "NO.")
    assert run(INSIDE).returncode == 2


# --- The page ------------------------------------------------------------------------------------


def test_the_page_says_what_it_does_not_do(client, org, pass_, member):
    question(client, pass_, "198.51.100.1")
    client.force_login(org.admin)
    page = client.get(reverse("gate:overview", args=[org.slug])).content.decode()
    assert "This only stops programs that ask" in page
    assert "container without internet" in page
    assert "198.51.100.1" in page
    viewer, _, _ = member(role=Membership.Role.VIEWER, org=org)
    client.force_login(viewer)
    page = client.get(reverse("gate:overview", args=[org.slug])).content.decode()
    assert "198.51.100.1" not in page


def test_a_target_with_code_in_it_is_shown_as_text(client, org, pass_):
    question(client, pass_, "<script>alert(1)</script>\u202e")
    client.force_login(org.admin)
    page = client.get(reverse("gate:overview", args=[org.slug])).content.decode()
    assert "<script>alert" not in page
    assert "\u202e" not in page


def test_only_an_administrator_changes_the_list_or_makes_the_file(client, org, member):
    analyst, _, _ = member(role=Membership.Role.ANALYST, org=org)
    client.force_login(analyst)
    for name in ("gate:never", "gate:file"):
        assert client.post(reverse(name, args=[org.slug]), {"days": 1}).status_code == 403
    client.force_login(org.admin)
    response = client.post(reverse("gate:file", args=[org.slug]), {"days": 1})
    assert opened(response.content.decode())["scopes"]
    assert AuditEvent.objects.filter(action="gate.file_made").count() == 1
    assert client.post(reverse("gate:file", args=[org.slug]), {"days": 90}).status_code == 302
    outsider, _, _ = member(name="Quayside Freight")
    client.force_login(outsider)
    assert client.post(reverse("gate:file", args=[org.slug]), {"days": 1}).status_code in (403, 404)
    assert Organization.objects.count() == 2


def test_the_only_thing_that_opens_connections_is_still_the_guard():
    root = Path(services.__file__).parent
    for file in root.glob("*.py"):
        source = file.read_text(encoding="utf-8")
        assert "import socket" not in source
        assert "netsafe" not in source
