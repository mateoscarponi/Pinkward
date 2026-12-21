"""The platform's key, the signed rules of engagement and the fingerprint of each run's
connections (ADR 0025)."""

import importlib
from datetime import time, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.apps import apps
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone

from core import audit_chain, signatures
from core.models import AuditEvent, SigningKey
from receipts import check_receipt
from tests.test_validation import network, new_run, org_setup, sign  # noqa: F401  (fixtures)
from validation import connections, engine
from validation.egress import BROKEN_RULES, EgressDenied, EgressGuard
from validation.models import LEVEL3, RULES, Level, Probe, TestingPolicy

pytestmark = pytest.mark.django_db
CONTENT = {"b": 1, "a": "ñ"}


# --- The key ------------------------------------------------------------------------------------


def test_what_is_signed_has_one_form_and_its_type_in_front():
    assert signatures.canonical(CONTENT) == '{"a":"ñ","b":1}'.encode()
    with pytest.raises(ValueError, match="Out of range"):
        signatures.canonical({"a": float("nan")})
    # DSSE's encoding (R40.1), in the platform and in the copy the stand-alone program has.
    expected = b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
    for encode in (signatures.message, check_receipt.message):
        assert encode("http://example.com/HelloWorld", b"hello world") == expected


def test_a_signature_for_one_use_never_passes_for_another():
    seal = signatures.seal(RULES, CONTENT)
    assert signatures.holds(RULES, CONTENT, seal)
    assert not signatures.holds(LEVEL3, CONTENT, seal)
    assert not signatures.holds(RULES, {**CONTENT, "b": 2}, seal)
    for damaged in ("", ":", "x:y", seal[:-4], seal.split(":")[0], "0" * 64 + seal[64:]):
        assert not signatures.holds(RULES, CONTENT, damaged)


def test_the_private_key_is_not_readable_in_the_database():
    signatures.seal(RULES, CONTENT)
    row = SigningKey.objects.get()
    private = signatures.open_key(row).private
    assert private.hex() not in row.sealed
    with override_settings(SECRET_KEY="another-secret-" + "y" * 40):
        assert signatures.open_key(row) is None


def test_a_key_written_straight_into_the_database_is_never_trusted():
    signatures.seal(RULES, CONTENT)
    forger = Ed25519PrivateKey.generate()
    public = forger.public_key().public_bytes_raw()
    row = SigningKey.objects.create(
        keyid=signatures.keyid_of(public),
        public_key="x",
        sealed=SigningKey.objects.get().sealed,  # borrowed from the real key
        in_use=False,
    )
    message = signatures.message(RULES, b"{}")
    assert not signatures.verify(RULES, b"{}", row.keyid, forger.sign(message))
    assert {key["state"] for key in signatures.published()} == {"in use", "not trusted"}


def test_a_new_key_keeps_the_old_signatures_and_forgets_the_old_private_part(capsys):
    seal = signatures.seal(RULES, CONTENT)
    call_command("signing_key", new=True)
    old = SigningKey.objects.get(in_use=False)
    assert signatures.open_key(old).private is None
    assert signatures.holds(RULES, CONTENT, seal)
    assert signatures.seal(RULES, CONTENT).split(":")[0] != old.keyid
    assert "replaced" in capsys.readouterr().out
    assert AuditEvent.objects.filter(action="platform.signing_key_changed").exists()


def test_nothing_a_leaked_key_signed_is_accepted():
    seal = signatures.seal(RULES, CONTENT)
    call_command("signing_key", leaked=True)
    assert not signatures.holds(RULES, CONTENT, seal)
    # Taking the mark off the row does not bring it back.
    SigningKey.objects.update(leaked_at=None)
    assert not signatures.holds(RULES, CONTENT, seal)


def test_keys_follow_a_change_of_the_platforms_secret(settings, capsys):
    seal = signatures.seal(RULES, CONTENT)
    call_command("signing_key", new=True)
    old_secret, settings.SECRET_KEY = settings.SECRET_KEY, "changed-" + "z" * 50
    assert not signatures.holds(RULES, CONTENT, seal)  # nobody kept the old secret: fail closed
    call_command("signing_key")
    assert "2 key(s) cannot be opened" in capsys.readouterr().err
    settings.SECRET_KEY_FALLBACKS = [old_secret]
    call_command("signing_key")
    settings.SECRET_KEY_FALLBACKS = []
    assert signatures.holds(RULES, CONTENT, seal)


# --- Rules of engagement ------------------------------------------------------------------------


def authorize(scope, user, level=Level.SAFE_ACTIVE):
    return EgressGuard(new_run(scope, user, level)).authorize(
        "192.0.2.10", 22, level=level, action="tcp"
    )


@pytest.mark.parametrize(
    "change",
    [
        {"level": Level.NON_INTRUSIVE},
        {"max_probes_per_minute": 600},
        {"window_start": None, "window_end": None},
        {"rules_of_engagement": "Anything goes, at any time, on every system we have."},
        {"contact": "someone-else@example.com"},
        {"protected_exception": "Nobody minds if the plant stops."},
        {"signature": ""},
        {"signed_at": timezone.now() + timedelta(days=30)},
    ],
)
def test_the_guard_refuses_rules_changed_outside_the_page(org_setup, change):  # noqa: F811
    admin, _, scope, _ = org_setup
    sign(scope, admin, window_start=time(0, 0), window_end=time(23, 59, 59, 999999))
    assert authorize(scope, admin)
    TestingPolicy.objects.filter(scope=scope).update(**change)
    scope.refresh_from_db()
    with pytest.raises(EgressDenied, match=BROKEN_RULES):
        authorize(scope, admin)
    assert Probe.objects.filter(outcome="denied", detail=BROKEN_RULES).exists()
    with pytest.raises(ValidationError, match="must read them and sign again"):
        engine.start_run(scope, user=admin)


def test_rules_do_not_move_to_another_network(org_setup):  # noqa: F811
    admin, _, scope, _ = org_setup
    policy = sign(scope, admin)
    type(scope).objects.filter(pk=scope.pk).update(value="192.0.0.0/16")
    assert not TestingPolicy.objects.get(pk=policy.pk).is_sealed


def test_level_3_needs_an_approval_the_platform_signed(client, org_setup, member):  # noqa: F811
    admin, org, scope, _ = org_setup
    other, _, _ = member(org=org)
    policy = sign(scope, admin, Level.SIMULATION)
    TestingPolicy.objects.update(level3_approved_by=other, level3_approved_at=timezone.now())
    policy = TestingPolicy.objects.get(pk=policy.pk)
    assert policy.effective_level() == Level.NON_INTRUSIVE  # written by hand: no approval
    policy.approve_level3(other)
    policy.save()
    assert policy.effective_level() == Level.SIMULATION
    # An approval is for those rules: signed again, it does not carry over.
    approval = (policy.level3_approved_by, policy.level3_approved_at, policy.level3_signature)
    policy.sign(admin)
    policy.level3_approved_by, policy.level3_approved_at, policy.level3_signature = approval
    assert policy.effective_level() == Level.NON_INTRUSIVE
    # And the page never approves rules that were changed since they were signed.
    policy.sign(admin)
    policy.save()
    TestingPolicy.objects.update(max_probes_per_minute=600)
    client.force_login(other)
    client.post(reverse("validation:approve", args=[org.slug, scope.pk]))
    assert TestingPolicy.objects.get(pk=policy.pk).level3_approved_by is None


def test_the_pages_say_when_rules_no_longer_match(client, org_setup):  # noqa: F811
    admin, org, scope, _ = org_setup
    sign(scope, admin)
    client.force_login(admin)

    def page(name, *extra):
        return client.get(reverse(f"validation:{name}", args=[org.slug, *extra])).content.decode()

    assert "Yes: they match the platform" in page("rules", scope.pk)
    TestingPolicy.objects.update(level=Level.NON_INTRUSIVE)
    assert "so no test can run" in page("rules", scope.pk)
    assert "no longer match what was signed" in page("policy", scope.pk)
    assert "Sign again" in page("overview")


def test_rules_from_before_the_key_keep_working_after_the_upgrade(org_setup, member):  # noqa: F811
    """The migration seals them as they are, once; from then on a change shows."""
    admin, org, scope, domain = org_setup
    other, _, _ = member(org=org)
    now = timezone.now()
    sign(
        scope,
        admin,
        Level.SIMULATION,
        approved_by=other,
        protected_exception="Plant stop",
        maintenance_start=now,
        maintenance_end=now + timedelta(hours=1),
    )
    engine.policy_for(domain)  # never signed: stays so
    TestingPolicy.objects.update(signature="", level3_signature="", sealed_at=None)
    assert TestingPolicy.objects.get(scope=scope).effective_level() == Level.PASSIVE
    migration = importlib.import_module("validation.migrations.0004_signed_rules")
    migration.seal_signed_rules(apps, None)
    policy = TestingPolicy.objects.get(scope=scope)
    assert policy.effective_level() == Level.SIMULATION
    assert policy.sealed_later
    assert TestingPolicy.objects.get(scope=domain).signature == ""


# --- Connections --------------------------------------------------------------------------------


def test_a_changed_list_of_connections_shows(client, org_setup, network):  # noqa: F811
    admin, org, scope, _ = org_setup
    sign(scope, admin, max_probes_per_minute=600)
    run = engine.start_run(scope, user=admin)
    guard = EgressGuard(run)
    assert connections.check(run) is connections.State.UNKNOWN
    engine.probes.tcp_connect(guard, "192.0.2.10", 22)
    with pytest.raises(EgressDenied):
        guard.authorize("203.0.113.9", 22, level=1, action="tcp")  # refusals count too
    engine._finish(run, run.Status.COMPLETED, "Done.")
    event = connections.event_for(run)
    assert event.details["connections"] == 2
    assert connections.check(run) is connections.State.INTACT
    assert audit_chain.verify(audit_chain.chain_for(org.pk)).ok

    probe = run.probes.first()
    Probe.objects.filter(pk=probe.pk).update(outcome="open")
    assert connections.check(run) is connections.State.CHANGED
    # A second fingerprint, made after the change, never replaces the first.
    connections.seal(run)
    assert connections.check(run) is connections.State.CHANGED
    client.force_login(admin)
    page = client.get(reverse("validation:run", args=[org.slug, run.pk])).content.decode()
    assert "changed after the test ended" in page

    Probe.objects.filter(pk=probe.pk).update(outcome=probe.outcome)
    assert connections.check(run) is connections.State.INTACT
    run.probes.last().delete()
    assert connections.check(run) is connections.State.CHANGED
    # Changing the event to match breaks the event instead.
    total, value = connections.digest(run)
    AuditEvent.objects.filter(pk=event.pk).update(details={"connections": total, "sha256": value})
    assert connections.check(run) is connections.State.CHANGED
