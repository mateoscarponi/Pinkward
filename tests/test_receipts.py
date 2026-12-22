"""Receipts of fixed problems: when one can be made, what it says and how it is checked."""

import base64
import io
import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import CommandError, call_command
from django.urls import reverse
from django.utils import timezone

from core import signatures
from core.models import AuditEvent
from orgs.models import Membership
from receipts import check_receipt, services
from receipts.models import Receipt
from remediation import services as remediation
from remediation.models import Finding
from tests.test_validation import _service, network, org_setup, sign  # noqa: F401  (fixtures)
from validation import engine
from validation.models import Probe, TestRun

pytestmark = pytest.mark.django_db
ADDRESS = "192.0.2.10"
HOST = "db.example.com"


@pytest.fixture
def fixed(org_setup, network):  # noqa: F811
    """A Redis service that a retest found closed."""
    admin, org, scope, _ = org_setup
    sign(scope, admin, max_probes_per_minute=600)
    asset = _service(org, scope, ADDRESS, 6379, fingerprint_id="redis", hostname=HOST)
    now = timezone.now()
    finding = Finding.objects.create(
        organization=org,
        asset=asset,
        fingerprint_id="redis",
        title=f"Redis on {HOST}",
        status=Finding.Status.MITIGATED,  # someone reported the fix: a retest confirms that
        first_seen=now,
        last_seen=now,
    )
    engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert finding.status == Finding.Status.RESOLVED
    finding.user = admin
    return finding


def make(finding, **extra):
    return services.make(finding, user=finding.user, **extra)


def keys_file() -> bytes:
    return json.dumps(services.public_keys()).encode()


def payload(receipt) -> dict:
    return json.loads(base64.b64decode(json.loads(receipt.envelope)["payload"]))


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def upload(data: bytes) -> dict:
    return {"receipt": SimpleUploadedFile("receipt.json", data)}


# --- What it says -------------------------------------------------------------------------------


def test_a_receipt_says_what_was_tested_and_hides_which_system(fixed):
    standing, said, _ = services.read(make(fixed))
    assert standing is services.Standing.HOLDS
    assert said["tested"]["how"] == "The port refused the connection."
    assert said["tested"]["service"] == "Port 6379, TCP"
    assert said["declared"]["organization"] == fixed.organization.name
    assert said["system"] == {"shown": False, "address": "", "name": ""}
    text = json.dumps(said)
    run = TestRun.objects.get()
    fingerprint = AuditEvent.objects.get(action="testing.connections_sealed").details["sha256"]
    # The fingerprint of the connections would let anyone find the address by trying them all.
    for secret in (ADDRESS, HOST, run.scope.value, fingerprint):
        assert secret not in text
    assert any("not a guarantee" in line for line in said["limits"])
    for word in ("attestation", "certificate", "rating"):
        assert word not in text.lower()


def test_the_system_is_named_only_if_someone_chooses_it(fixed):
    said = payload(make(fixed, show_system=True))
    assert said["system"] == {"shown": True, "address": ADDRESS, "name": HOST}
    assert ADDRESS in check_receipt.report(said)


def test_what_a_person_said_is_apart_from_what_a_test_saw(fixed):
    fixed.triage = {"label": "Nothing found", "note": f"Looked at {HOST}"}
    fixed.save()
    proofs = fixed.asset.scope.proofs
    proofs.update(method="dns_txt")
    said = payload(make(fixed))
    assert said["declared"]["intrusion"] == "Nothing found"
    assert HOST not in json.dumps(said)
    assert "DNS" in said["tested"]["control"]
    assert said["declared"]["control"] == ""
    proofs.update(method="attestation")
    said = payload(make(fixed))
    assert said["tested"]["control"] == ""
    assert "No test did" in said["declared"]["control"]


# --- When it cannot be made ---------------------------------------------------------------------


def refused(finding, match):
    with pytest.raises(ValidationError, match=match):
        make(finding)
    assert not Receipt.objects.exists()


def test_no_receipt_for_an_open_or_only_reported_fix(fixed):
    remediation.reopen(fixed, user=fixed.user)
    refused(fixed, "Only a problem that a test found fixed")
    remediation.report_fixed(fixed, user=fixed.user, note="Done")
    refused(fixed, "Only a problem that a test found fixed")


def test_a_row_edited_to_look_fixed_gets_no_receipt(fixed):
    """The finding's own row says so, but the activity record does not."""
    remediation.reopen(fixed, user=fixed.user)
    now = timezone.now()
    fixed.status, fixed.resolved_at, fixed.verified_fixed_at = "resolved", now, now
    fixed.verification = {"run": TestRun.objects.get().pk, "result": "fixed"}
    fixed.save()
    refused(fixed, "No test of this platform")


def test_the_proof_of_one_problem_is_no_proof_of_another(fixed):
    Finding.objects.filter(pk=fixed.pk).update(fingerprint_id="rdp")
    refused(fixed, "not complete")


def test_the_proof_is_about_that_address(fixed):
    type(fixed.asset).objects.filter(pk=fixed.asset_id).update(ip="192.0.2.99")
    fixed.refresh_from_db()
    refused(fixed, "do not show the fix")


def test_a_changed_list_of_connections_stops_the_signature(fixed):
    Probe.objects.update(detail="something else")
    refused(fixed, "changed after the test ended")


def test_a_changed_activity_record_stops_the_signature(fixed):
    services.record("org.viewed", organization=fixed.organization)
    AuditEvent.objects.filter(action="org.viewed").update(actor_ref="999")
    refused(fixed, "activity record was changed")


def test_a_udp_service_gets_no_receipt(fixed):
    type(fixed.asset).objects.filter(pk=fixed.asset_id).update(transport="udp")
    refused(fixed, "only see TCP")


# --- Checking a file ----------------------------------------------------------------------------


def variants(receipt) -> dict:
    """The same receipt, spoiled in the ways someone would try."""
    good = json.loads(receipt.envelope)
    said = payload(receipt)
    keyid, sig = good["signatures"][0]["keyid"], good["signatures"][0]["sig"]
    forger = Ed25519PrivateKey.generate()
    public = forger.public_key().public_bytes_raw()
    changed = json.dumps({**said, "made_at": "2030-01-01 00:00 UTC"}).encode()
    kind = check_receipt.PAYLOAD_TYPE
    false = b64(forger.sign(check_receipt.message(kind, changed)))

    def signed_by(name, signature, body=changed):
        return {
            "payloadType": kind,
            "payload": b64(body),
            "signatures": [{"keyid": name, "sig": signature}],
        }

    # Signed by this platform's real key, but for something else.
    rules_key, rules = signatures.seal("pinkward/rules-of-engagement/v1", said).split(":")
    return {
        "changed content": {**good, "payload": b64(changed)},
        "same content, other bytes": {**good, "payload": b64(json.dumps(said, indent=1).encode())},
        "another key under our id": signed_by(keyid, false),
        "a key we never had": signed_by(signatures.keyid_of(public), false),
        "the forger's key inside the file": {
            **signed_by(signatures.keyid_of(public), false),
            "public_key": b64(public),
        },
        "an algorithm in the file": {**good, "alg": "none"},
        "an algorithm in the signature": {
            **good,
            "signatures": [{"keyid": keyid, "sig": sig, "alg": "HS256"}],
        },
        "no signature": {**good, "signatures": []},
        "an empty signature": {**good, "signatures": [{"keyid": keyid, "sig": ""}]},
        "two signatures": {**good, "signatures": good["signatures"] * 2},
        "a list as the key's id": {**good, "signatures": [{"keyid": [], "sig": sig}]},
        "another type": {**good, "payloadType": "application/json"},
        "another way to write the bytes": {**good, "payload": good["payload"] + "\n"},
        "a list": [good],
        "a signature of the rules": signed_by(rules_key, rules, signatures.canonical(said)),
    }


def test_nothing_but_the_exact_file_passes(fixed):
    receipt = make(fixed)
    keys = check_receipt.read_keys(keys_file())
    assert check_receipt.check(receipt.envelope.encode(), keys) == payload(receipt)
    accepted = []
    for name, envelope in variants(receipt).items():
        try:
            check_receipt.check(json.dumps(envelope).encode(), keys)
        except check_receipt.NotValid:
            continue
        accepted.append(name)
    assert accepted == []


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\xff\xfe",
        b"null",
        b"{}",
        b"NaN",
        b"[" * 60_000,
        b'{"payloadType": "x", "payloadType": "y"}',
        b" " * (check_receipt.MAX_BYTES + 1),
    ],
    ids=["empty", "not text", "null", "no fields", "NaN", "deep", "twins", "large"],
)
def test_strange_files_are_refused_without_an_error(client, data):
    with pytest.raises(check_receipt.NotValid):
        services.check(data)
    response = client.post(reverse("receipt_check"), upload(data))
    assert response.status_code == 200
    assert b"Not valid" in response.content


def test_a_file_of_keys_must_hold_together():
    signatures.sign("x", b"y")
    good = services.public_keys()["keys"][0]
    for change in (
        {"algorithm": "none"},
        {"keyid": "0" * 64},
        {"public_key": b64(b"0" * 32)},
        {"public_key": None},
    ):
        with pytest.raises(check_receipt.NotValid):
            check_receipt.read_keys(json.dumps({"keys": [{**good, **change}]}).encode())
    with pytest.raises(check_receipt.NotValid):
        check_receipt.read_keys(json.dumps({"keys": [good, good]}).encode())


def test_old_receipts_survive_a_new_key_but_not_a_leak(fixed):
    receipt = make(fixed)
    call_command("signing_key", new=True, stdout=io.StringIO())
    assert services.read(receipt)[0] is services.Standing.HOLDS
    second = make(fixed)
    call_command("signing_key", leaked=True, stdout=io.StringIO())
    standing, said, why = services.read(second)
    assert (standing, said) == (services.Standing.BROKEN, None)
    assert "leaked" in why


def test_the_program_works_alone(fixed, tmp_path):
    """Copied to an empty folder, with Python's isolated mode: no Django, no Pinkward."""
    receipt = make(fixed)
    program = tmp_path / "check_receipt.py"
    program.write_bytes(Path(check_receipt.__file__).read_bytes())
    (tmp_path / "receipt.json").write_text(receipt.envelope, encoding="utf-8")
    (tmp_path / "keys.json").write_bytes(keys_file())

    def run():
        return subprocess.run(  # noqa: S603
            [sys.executable, "-I", str(program), "receipt.json", "keys.json"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=False,
        )

    good = run()
    assert good.returncode == 0, good.stderr
    assert "The signature is right" in good.stdout
    assert "What it does not say" in good.stdout
    broken = {**json.loads(receipt.envelope), "payload": b64(b"{}")}
    (tmp_path / "receipt.json").write_text(json.dumps(broken), encoding="utf-8")
    bad = run()
    assert bad.returncode == 1
    assert bad.stdout.startswith("NOT VALID.")


def test_the_command_checks_with_our_keys_or_with_a_file(fixed, tmp_path, capsys):
    receipt, keys = tmp_path / "receipt.json", tmp_path / "keys.json"
    receipt.write_text(make(fixed).envelope, encoding="utf-8")
    keys.write_bytes(keys_file())
    call_command("verify_receipt", str(receipt))
    call_command("verify_receipt", str(receipt), keys=str(keys))
    assert capsys.readouterr().out.count("The signature is right") == 2
    receipt.write_text("{}", encoding="utf-8")
    with pytest.raises(CommandError, match="NOT VALID"):
        call_command("verify_receipt", str(receipt))


def test_a_receipt_cannot_drive_a_terminal(fixed):
    fixed.organization.name = "Odd \x1b[2J\x07 Org"
    fixed.organization.save()
    text = check_receipt.report(payload(make(fixed)))
    assert "\x1b" not in text
    assert "\x07" not in text


# --- The pages ----------------------------------------------------------------------------------


def test_from_the_problem_to_the_file_and_its_check(client, fixed):
    org = fixed.organization
    client.force_login(fixed.user)
    new = reverse("receipts:new", args=[org.slug, fixed.pk])
    problem = client.get(reverse("remediation:detail", args=[org.slug, fixed.pk]))
    assert new in problem.content.decode()
    assert "Leave it off unless" in client.get(new).content.decode()
    response = client.post(new)
    receipt = Receipt.objects.get()
    assert not receipt.shows_system
    page = client.get(response.url).content.decode()
    assert "Still fixed, as far as we know" in page
    assert "The port refused the connection." in page
    assert ADDRESS not in page
    file = client.get(reverse("receipts:download", args=[org.slug, receipt.pk]))
    assert file["Content-Disposition"].startswith("attachment")
    assert file.content.decode() == receipt.envelope

    client.logout()  # whoever received it has no account
    assert client.get(reverse("receipt_check")).status_code == 200
    answer = client.post(reverse("receipt_check"), upload(file.content)).content.decode()
    assert "The signature is right" in answer
    assert "cannot tell you if the problem came back" in answer
    keys = client.get(reverse("receipt_keys_json"))
    assert check_receipt.check(file.content, check_receipt.read_keys(keys.content))
    assert client.get(reverse("receipt_keys")).status_code == 200
    program = client.get(reverse("receipt_script")).content.decode()
    assert "def check(data" in program


def test_the_page_says_when_the_problem_came_back(client, fixed):
    receipt = make(fixed)
    remediation.reopen(fixed, user=fixed.user)
    client.force_login(fixed.user)
    page = client.get(reverse("receipts:detail", args=[fixed.organization.slug, receipt.pk]))
    assert "Do not use: the problem came back" in page.content.decode()
    remediation.report_fixed(fixed, user=fixed.user)
    engine.retest(fixed, user=fixed.user)
    # Fixed again: that is another fix, and it needs another receipt.
    assert services.read(Receipt.objects.get())[0] is services.Standing.CAME_BACK
    assert services.read(make(fixed))[0] is services.Standing.HOLDS
    fixed.delete()
    receipt = Receipt.objects.get(pk=receipt.pk)
    assert services.read(receipt)[0] is services.Standing.UNKNOWN


def test_the_public_page_does_not_reveal_that_it_came_back(client, fixed):
    """A stranger holding the file must not learn from us that the door is open again."""
    data = make(fixed).envelope.encode()
    before = client.post(reverse("receipt_check"), upload(data)).context["said"]
    remediation.reopen(fixed, user=fixed.user)
    page = client.post(reverse("receipt_check"), upload(data))
    assert page.context["said"] == before
    assert b"Do not use" not in page.content


def test_a_file_swapped_in_the_database_is_noticed(fixed):
    one, two = make(fixed), make(fixed)
    two.envelope = one.envelope
    two.save()
    assert services.read(two)[0] is services.Standing.BROKEN


def test_only_an_administrator_makes_one_and_only_members_see_it(client, fixed, member):
    org = fixed.organization
    receipt = make(fixed)
    new = reverse("receipts:new", args=[org.slug, fixed.pk])
    detail = reverse("receipts:detail", args=[org.slug, receipt.pk])
    file = reverse("receipts:download", args=[org.slug, receipt.pk])
    analyst, _, _ = member(role=Membership.Role.ANALYST, org=org)
    client.force_login(analyst)
    assert client.post(new).status_code == 403
    assert client.get(detail).status_code == 200
    stranger, elsewhere, _ = member()
    client.force_login(stranger)
    for path in (new, detail, file):
        assert client.get(path).status_code == 404
        # Nor through their own organization's address.
        other = path.replace(f"/{org.slug}/", f"/{elsewhere.slug}/", 1)
        assert client.get(other).status_code == 404
    assert client.post(new).status_code == 404
    assert Receipt.objects.count() == 1


def test_the_public_page_has_a_limit(client, monkeypatch):
    monkeypatch.setattr("receipts.views.CHECKS_PER_MINUTE", 1)
    assert client.post(reverse("receipt_check")).status_code == 200
    assert client.post(reverse("receipt_check")).status_code == 429


def test_a_training_receipt_says_it_is_one(make_user):
    make_user(username="trainer")
    call_command("load_training_data", username="trainer", history=True, stdout=io.StringIO())
    said = payload(Receipt.objects.get())
    assert said["training"]
    assert "TRAINING EXAMPLE" in check_receipt.report(said)
