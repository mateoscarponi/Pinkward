"""The tamper-evident audit log and the evidence pack (ADR 0008)."""

import hashlib
import io
import json
import zipfile
from datetime import timedelta
from importlib import import_module

import pytest
from django.apps import apps
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import OperationalError
from django.test import RequestFactory
from django.urls import reverse
from django.utils import timezone

from core import audit_chain
from core.audit import purge_expired, record
from core.models import AuditChainHead, AuditEvent
from inventory.importers import Row
from inventory.services import run_import
from orgs.models import Membership
from tests.test_inventory_import import verified_scope

pytestmark = pytest.mark.django_db


@pytest.fixture
def org(member):
    user, org, _ = member(role=Membership.Role.ADMIN)
    org.user = user
    return org


def chain_of(org) -> str:
    return audit_chain.chain_for(org.pk)


def events(org, count=5) -> list[AuditEvent]:
    return [record(f"test.event.{n}", organization=org, n=n) for n in range(1, count + 1)]


def check(org) -> audit_chain.Verification:
    return audit_chain.verify(chain_of(org))


# --- The chain -----------------------------------------------------------------------------------


def test_events_form_one_chain_per_organization(org, make_org):
    other = make_org()
    written = events(org, 3)
    record("other.event", organization=other)
    record("platform.event")
    assert [e.sequence for e in written] == [1, 2, 3]
    assert written[0].previous_hash == audit_chain.GENESIS
    assert written[1].previous_hash == written[0].hash
    assert written[2].previous_hash == written[1].hash
    assert all(len(e.hash) == 64 for e in written)
    head = AuditChainHead.objects.get(chain=chain_of(org))
    assert (head.sequence, head.hash) == (3, written[2].hash)
    reports = {r.chain: r for r in audit_chain.verify_all()}
    assert set(reports) == {chain_of(org), chain_of(other), "platform"}
    assert all(r.ok for r in reports.values())
    assert reports[chain_of(org)].summary.startswith("intact, 3 events (#1 to #3)")


def test_the_hash_covers_what_the_database_stores():
    request = RequestFactory().get("/", REMOTE_ADDR="2001:0db8:0000::0001")
    event = record("ip.event", request=request, ratio=0.5, items=[3, 1], text="ñandú")
    stored = AuditEvent.objects.get(pk=event.pk)
    assert stored.ip_address == "2001:db8::1"
    assert audit_chain.digest(stored) == stored.hash
    assert audit_chain.verify("platform").ok


@pytest.mark.parametrize(
    "change",
    [
        {"details": {"n": 99}},
        {"action": "test.rewritten"},
        {"target_id": "42"},
        {"ip_address": "203.0.113.9"},
        {"actor_ref": "7"},
        {"created_at": timezone.now() - timedelta(days=3)},
    ],
)
def test_changing_an_event_breaks_the_chain_at_that_event(org, change):
    written = events(org)
    AuditEvent.objects.filter(pk=written[2].pk).update(**change)
    report = check(org)
    assert not report.ok
    assert report.broken_at == 3
    assert report.reason == "Event #3 was changed after it was written."
    assert report.events == 2  # the two before it are intact


def test_deleting_an_event_breaks_the_chain(org):
    written = events(org)
    AuditEvent.objects.filter(pk=written[1].pk).delete()
    report = check(org)
    assert (report.ok, report.broken_at) == (False, 2)
    assert report.reason == "Event #2 is missing: deleted."
    AuditEvent.objects.filter(pk__in=[written[2].pk, written[3].pk]).delete()
    assert check(org).reason == "Events #2 to #4 are missing: deleted."


def test_deleting_the_newest_events_is_noticed(org):
    written = events(org)
    AuditEvent.objects.filter(pk=written[-1].pk).delete()
    report = check(org)
    assert (report.ok, report.broken_at) == (False, 5)
    assert report.reason == "The newest event was deleted."
    AuditEvent.objects.filter(chain=chain_of(org)).delete()
    assert check(org).reason == "Every event of the chain was deleted."


def test_reordering_events_breaks_the_chain(org):
    written = events(org)
    second, third = written[1], written[2]
    AuditEvent.objects.filter(pk=second.pk).update(sequence=999)
    AuditEvent.objects.filter(pk=third.pk).update(sequence=2)
    AuditEvent.objects.filter(pk=second.pk).update(sequence=3)
    report = check(org)
    assert (report.ok, report.broken_at) == (False, 2)
    assert "does not follow the event before it" in report.reason


def test_an_event_moved_to_another_chain_breaks_both(org, make_org):
    other = make_org()
    written = events(org, 3)
    events(other, 2)
    AuditEvent.objects.filter(pk=written[1].pk).update(chain=chain_of(other), sequence=3)
    assert check(org).broken_at == 2
    assert check(other).broken_at == 3


def test_tampering_in_one_organization_leaves_the_others_intact(org, make_org):
    other = make_org()
    written = events(org, 3)
    events(other, 3)
    AuditEvent.objects.filter(pk=written[0].pk).update(details={"forged": True})
    assert not check(org).ok
    assert check(other).ok


def test_appends_retry_when_sqlite_reports_a_concurrent_writer(monkeypatch):
    calls = []
    original = audit_chain._append

    def flaky(*args, **kwargs):
        calls.append(1)
        if len(calls) < 3:
            raise OperationalError("database table is locked")
        return original(*args, **kwargs)

    monkeypatch.setattr(audit_chain, "_append", flaky)
    monkeypatch.setattr(audit_chain, "_may_retry", lambda: True)  # SQLite, outermost write
    monkeypatch.setattr(audit_chain.time, "sleep", lambda seconds: None)
    event = record("retried.event")
    assert len(calls) == 3
    assert event.sequence == 1

    def broken(*args, **kwargs):
        raise OperationalError("no such table: core_auditevent")

    monkeypatch.setattr(audit_chain, "_append", broken)
    with pytest.raises(OperationalError):
        record("other.event")  # not a lock: never retried
    calls.clear()
    monkeypatch.setattr(audit_chain, "_append", flaky)
    monkeypatch.setattr(audit_chain, "_may_retry", lambda: False)  # PostgreSQL waits instead
    with pytest.raises(OperationalError):
        record("third.event")
    assert len(calls) == 1


# --- Retention ------------------------------------------------------------------------------------


def _age(event, days):
    AuditEvent.objects.filter(pk=event.pk).update(created_at=timezone.now() - timedelta(days=days))


def test_the_purge_leaves_an_anchor_and_the_chain_still_verifies(org):
    written = events(org, 4)
    _age(written[0], 400)
    _age(written[1], 300)
    assert purge_expired(180) == 2
    remaining = list(
        AuditEvent.objects.filter(chain=chain_of(org))
        .order_by("sequence")
        .values_list("sequence", "action")
    )
    assert remaining == [
        (3, "test.event.3"),
        (4, "test.event.4"),
        (5, audit_chain.ANCHOR),
    ]
    anchor = AuditEvent.objects.get(chain=chain_of(org), action=audit_chain.ANCHOR)
    assert anchor.details["purged_through"] == 2
    assert anchor.details["purged_hash"] == written[1].hash
    assert anchor.details["retention_days"] == 180
    report = check(org)
    assert report.ok, report.reason
    assert (report.first, report.last, report.anchor["purged_through"]) == (3, 5, 2)
    # A second purge with nothing old leaves the chain as it was.
    assert purge_expired(180) == 0
    assert check(org).ok


def test_the_purge_keeps_the_chain_of_a_deleted_organization(org):
    chain = chain_of(org)
    written = events(org, 2)
    _age(written[0], 400)
    org.delete()
    assert purge_expired(180) == 1
    anchor = AuditEvent.objects.get(chain=chain, action=audit_chain.ANCHOR)
    assert anchor.organization_id is None
    assert audit_chain.verify(chain).ok


def test_deleting_old_events_without_the_purge_breaks_the_chain(org):
    written = events(org, 3)
    AuditEvent.objects.filter(pk=written[0].pk).delete()
    report = check(org)
    assert (report.ok, report.broken_at) == (False, 2)
    assert report.reason == "Events up to #1 were deleted without an anchor."


# --- Command, page and evidence pack -------------------------------------------------------


def test_the_command_says_where_each_chain_breaks(org, capsys):
    written = events(org, 3)
    call_command("verify_audit_chain")
    assert "intact, 3 events" in capsys.readouterr().out
    AuditEvent.objects.filter(pk=written[1].pk).update(action="test.rewritten")
    with pytest.raises(CommandError, match="1 of 1 chain"):
        call_command("verify_audit_chain", organization=org.slug)
    out = capsys.readouterr().out
    assert "broken at event #2: Event #2 was changed after it was written." in out
    with pytest.raises(CommandError, match="No organization"):
        call_command("verify_audit_chain", organization="nobody")


def test_the_audit_page_shows_an_intact_or_broken_chain(client, org, member):
    request = RequestFactory().get("/", REMOTE_ADDR="198.51.100.77")
    written = events(org, 3)
    record("with.address", request=request, organization=org)
    url = reverse("reports:audit", args=[org.slug])
    client.force_login(org.user)
    page = client.get(url).content.decode()
    assert "Chain intact" in page
    assert "from #1 to #4" in page
    assert "Latest actions" in page
    assert "with.address" in page
    assert "198.51.100.77" not in page  # addresses are never shown
    viewer, _, _ = member(role=Membership.Role.VIEWER, org=org)
    client.force_login(viewer)
    page = client.get(url).content.decode()
    assert "Chain intact" in page
    assert "Latest actions" not in page
    AuditEvent.objects.filter(pk=written[1].pk).delete()
    page = client.get(url).content.decode()
    assert "Chain broken at event #2" in page
    assert "Event #2 is missing" in page
    outsider, _, _ = member()
    client.force_login(outsider)
    assert client.get(url).status_code == 404


def _unzip(content: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def test_the_evidence_pack_holds_the_report_the_evidence_and_a_manifest(client, org):
    verified_scope(org, "192.0.2.0/24")
    run_import(org, [Row(ip="192.0.2.10", port=502, protocol="modbus")], source="inventory")
    head = check(org).head_hash
    client.force_login(org.user)
    response = client.get(reverse("reports:evidence", args=[org.slug]))
    assert response["Content-Type"] == "application/zip"
    assert f"evidence-{org.slug}-" in response["Content-Disposition"]
    files = _unzip(response.content)
    for name in (
        "README.txt",
        "report.html",
        "report.json",
        "findings.csv",
        "posture-checks.csv",
        "audit/chain.json",
        "manifest.json",
        "SHA256SUMS",
        "evidence/nist-csf-2.0/ID.RA-01.json",
        "evidence/nist-csf-2.0/RS.MI-02.json",
        "evidence/cis-controls-v8/control-01.json",
        "evidence/cis-controls-v8/control-18.json",
    ):
        assert name in files, name

    manifest = json.loads(files["manifest.json"])
    assert manifest["format"] == "breakwater-evidence-pack"
    listed = {f["path"]: f for f in manifest["files"]}
    assert set(listed) == set(files) - {"manifest.json", "SHA256SUMS"}
    for path, entry in listed.items():
        assert entry["sha256"] == hashlib.sha256(files[path]).hexdigest(), path
        assert entry["bytes"] == len(files[path])
    sums = dict(reversed(line.split("  ", 1)) for line in files["SHA256SUMS"].decode().splitlines())
    assert set(sums) == set(files) - {"SHA256SUMS"}
    assert all(hashlib.sha256(files[p]).hexdigest() == digest for p, digest in sums.items())

    assert manifest["audit_chain"]["head_hash"] == head
    assert manifest["audit_chain"]["intact"] is True
    exposure = json.loads(files["evidence/nist-csf-2.0/ID.RA-01.json"])
    assert [item["type"] for item in exposure["gaps"]] == ["finding"]
    assert exposure["gaps"][0]["asset"] == "192.0.2.10:502/tcp"
    assert b"<script" not in files["report.html"]
    assert b"sha256sum -c SHA256SUMS" in files["README.txt"]
    event = AuditEvent.objects.filter(action="report.exported", organization=org).latest("sequence")
    assert event.details["format"] == "zip"
    assert event.details["audit_head"] == head


def test_only_members_get_the_evidence_pack(client, org, member):
    outsider, _, _ = member()
    client.force_login(outsider)
    assert client.get(reverse("reports:evidence", args=[org.slug])).status_code == 404


def test_the_migration_chains_events_written_before_it():
    migration = import_module("core.migrations.0003_audit_chain_data")
    AuditEvent.objects.all().delete()
    AuditChainHead.objects.all().delete()
    now = timezone.now()
    for offset, action in enumerate(["old.first", "old.second", "old.third"]):
        AuditEvent.objects.create(
            action=action, created_at=now - timedelta(hours=3 - offset), sequence=900 + offset
        )
    migration.forwards(apps, None)
    report = audit_chain.verify("platform")
    assert report.ok, report.reason
    assert (report.first, report.last) == (1, 3)
    assert list(AuditEvent.objects.order_by("sequence").values_list("action", flat=True)) == [
        "old.first",
        "old.second",
        "old.third",
    ]
    event = record("new.event")
    assert event.sequence == 4
    assert audit_chain.verify("platform").ok
