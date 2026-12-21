"""The vendor access register (ADR 0018).

Vendors and their ways in are what people record: the platform reminds the person in charge,
opens a finding when an access passes its end date or its review, closes it when the register
changes, and never retests it. Evidence files are kept as they came and never opened. Every page
belongs to one organization. Nothing here reaches the network.
"""

from __future__ import annotations

import hashlib
from datetime import timedelta

import pytest
import yaml
from django.core import mail
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from django.utils import timezone
from django.utils.html import escape

from core import local_mode, navigation
from core.models import AuditEvent
from inventory.importers import Row
from inventory.management.commands.load_training_data import DEFAULT_NAMES, LOGISTICS_SERVICES
from inventory.models import Asset
from inventory.services import run_import
from knowledge import checks as knowledge_checks
from knowledge import vendor_access
from knowledge.changes import RECORDED, is_recorded, resolve
from knowledge.controls import evidence_kinds
from knowledge.schema import SchemaError
from orgs.models import Membership
from remediation import lifecycle
from remediation.models import Finding
from reports import services as reports
from scopes.models import Scope
from tests.test_inventory_import import verified_scope
from validation import engine
from vendors import findings, forms, services, tasks, training, uploads
from vendors.models import AccessReview, Vendor, VendorAccess, VendorEvidence, today

pytestmark = pytest.mark.django_db

ADMIN = Membership.Role.ADMIN
ANALYST = Membership.Role.ANALYST
VIEWER = Membership.Role.VIEWER
RDP = Row(ip="192.0.2.30", port=3389, protocol="rdp", product="Remote Desktop")
REDIS = Row(ip="192.0.2.21", port=6379, protocol="redis", product="Redis")
VPN = Row(
    ip="192.0.2.10", port=443, protocol="ssl-vpn", vendor="Fortinet", product="FortiGate SSL VPN"
)
RULE = "lapsed-vendor-access-on-remote-or-industrial-host"
PDF = b"%PDF-1.4\n% a test file\n%%EOF\n"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16


@pytest.fixture
def org(member):
    """An organization with an administrator, an analyst and a viewer, a verified network and
    three services: Remote Desktop (a way in), Redis, and an SSL VPN gateway (a way in)."""
    admin, organization, _ = member(role=ADMIN)
    analyst, _, _ = member(role=ANALYST, org=organization)
    viewer, _, _ = member(role=VIEWER, org=organization)
    for user, name in ((admin, "admin"), (analyst, "analyst"), (viewer, "viewer")):
        user.email = f"{name}@example.com"
        user.save(update_fields=["email"])
    organization.admin, organization.analyst, organization.viewer = admin, analyst, viewer
    verified_scope(organization, "192.0.2.0/24")
    run_import(organization, [RDP, REDIS, VPN], source="inventory")
    return organization


@pytest.fixture
def other(member):
    """Another organization, with its own vendor, access and file."""
    admin, organization, _ = member(role=ADMIN)
    verified_scope(organization, "198.51.100.0/24")
    run_import(
        organization,
        [Row(ip="198.51.100.30", port=3389, protocol="rdp", product="Remote Desktop")],
        source="inventory",
    )
    vendor = services.create_vendor(organization, user=admin, data={"name": "Elsewhere Ltd"})
    access = services.create_access(
        vendor,
        user=admin,
        data=_data(ends=-3),
        assets=[Asset.objects.get(organization=organization, port=3389)],
    )
    evidence = services.upload_evidence(
        vendor,
        user=admin,
        kind=VendorEvidence.Kind.SOC2,
        title="Their report",
        covers_until=None,
        checked=uploads.Checked(PDF, "theirs.pdf", "application/pdf", "0" * 64),
    )
    organization.admin = admin
    organization.vendor, organization.access, organization.evidence = vendor, access, evidence
    return organization


def _data(*, method="remote_support", ends=60, reviewed=-10, every=90, owner=None, starts=-200):
    on = today()
    return {
        "method": method,
        "purpose": "Help desk for the warehouse computers",
        "account": "support-tool-1",
        "owner": owner,
        "starts_on": on + timedelta(days=starts),
        "ends_on": on + timedelta(days=ends),
        "review_every": every,
        "last_reviewed_on": on + timedelta(days=reviewed),
    }


def service(org, port) -> Asset:
    return Asset.objects.get(organization=org, kind=Asset.Kind.SERVICE, port=port)


def make_access(org, *, ports=(3389,), name="Kestrel Help Desk", **data) -> VendorAccess:
    vendor, _ = Vendor.objects.get_or_create(organization=org, name=name)
    return services.create_access(
        vendor,
        user=org.admin,
        data=_data(**data),
        assets=[service(org, port) for port in ports],
    )


def vendor_finding(access, type_id=findings.EXPIRED) -> Finding:
    return Finding.objects.get(
        organization=access.organization, fingerprint_id=findings.key(access, type_id)
    )


def login(client, user):
    client.force_login(user)
    return client


def url(name, org, *args):
    return reverse(f"vendors:{name}", args=[org.slug, *args])


def actions(org) -> list[str]:
    return list(
        AuditEvent.objects.filter(organization=org, action__startswith="vendors.")
        .order_by("pk")
        .values_list("action", flat=True)
    )


# --- The knowledge ------------------------------------------------------------------------------


def test_the_vendor_access_file_defines_every_way_in():
    data = vendor_access.get()
    assert set(data.methods) == set(vendor_access.METHODS)
    assert data.packs == {"remote-access", "industrial-and-building", "ai-services"}
    assert set(vendor_access.METHODS) == {value for value, _ in VendorAccess.Method.choices}
    for method in data.methods.values():
        assert 3 <= len(method.review) <= 8
        assert all(ref.url.startswith("https://") for ref in method.references)
        assert len(set(method.item_ids)) == len(method.item_ids)


def _raw() -> dict:
    return yaml.safe_load(vendor_access.VENDOR_ACCESS_FILE.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "spoil",
    [
        lambda d: d.update(version=2),
        lambda d: d.update(extra=1),
        lambda d: d.update(packs=["no-such-pack"]),
        lambda d: d["methods"].pop("vpn"),
        lambda d: d["methods"]["vpn"].update(colour="blue"),
        lambda d: d["methods"]["vpn"].pop("summary"),
        lambda d: d["methods"]["vpn"].update(summary="Too short."),
        lambda d: d["methods"]["vpn"]["review"].append(dict(d["methods"]["vpn"]["review"][0])),
        lambda d: d["methods"]["vpn"].update(review=d["methods"]["vpn"]["review"][:2]),
        lambda d: d["methods"]["vpn"]["review"][0].update(id="Bad Id"),
        lambda d: d["methods"]["vpn"]["review"][0].update(when="now"),
        lambda d: d["methods"]["vpn"]["references"][0].update(url="http://example.com/"),
        lambda d: d["methods"]["vpn"].update(references=[]),
    ],
)
def test_a_broken_vendor_access_file_is_refused(spoil):
    data = _raw()
    spoil(data)
    with pytest.raises(SchemaError):
        vendor_access.parse(data)


def test_the_system_check_reports_a_broken_vendor_access_file(monkeypatch):
    def broken():
        raise SchemaError("vendor_access.yaml: version must be 1")

    monkeypatch.setattr(knowledge_checks, "load_vendor_access", broken)
    errors = knowledge_checks.knowledge_base_is_valid()
    assert [error.id for error in errors] == ["knowledge.E008"]


def test_the_load_reports_the_file_name(tmp_path):
    path = tmp_path / "vendor_access.yaml"
    path.write_text("version: 2\n", encoding="utf-8")
    with pytest.raises(SchemaError, match=r"vendor_access\.yaml"):
        vendor_access.load(path)


def test_register_findings_are_recorded_change_types():
    assert {findings.EXPIRED, findings.UNREVIEWED} == RECORDED
    kind = resolve("change:vendor-access-expired:12")
    assert kind is not None
    assert kind.recorded
    assert kind.id == findings.EXPIRED
    assert resolve("change:vendor-access-unreviewed:not-a-number") is None
    assert not resolve("change:lookalike-domain:3").recorded
    assert is_recorded("change:vendor-access-unreviewed:4")
    assert not is_recorded("change:lookalike-domain:4")
    assert not is_recorded("rdp-remote-desktop")
    names = {text for key, text in evidence_kinds().items() if key.startswith("change:vendor")}
    assert names == {
        "the vendor access register shows a vendor access past its end date",
        "the vendor access register shows a vendor access not reviewed in time",
    }
    assert {"vendor-register", "vendor-assurance", "vendor-agreement"} <= set(evidence_kinds())


# --- The register -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ends", "reviewed", "every", "status", "state"),
    [
        (60, -10, 90, "active", "ok"),
        (10, -10, 90, "active", "ending"),
        (60, -80, 90, "active", "review_soon"),
        (60, -91, 90, "active", "overdue"),
        (-1, -91, 90, "active", "expired"),
        (-1, -91, 90, "ended", "ended"),
    ],
)
def test_the_state_of_an_access(ends, reviewed, every, status, state):
    on = today()
    access = VendorAccess(
        ends_on=on + timedelta(days=ends),
        last_reviewed_on=on + timedelta(days=reviewed),
        review_every=every,
        status=status,
    )
    assert access.state(on) == state
    assert access.annotate(on).current_state == state
    assert access.state_label
    assert access.state_tone


def test_when_evidence_counts_as_current():
    on = today()
    report = VendorEvidence(kind=VendorEvidence.Kind.SOC2, uploaded_at=timezone.now())
    assert report.is_current(on)
    report.uploaded_at = timezone.now() - timedelta(days=400)
    assert not report.is_current(on)
    report.covers_until = on + timedelta(days=1)
    assert report.is_current(on)
    report.covers_until = on - timedelta(days=1)
    assert not report.is_current(on)
    agreement = VendorEvidence(
        kind=VendorEvidence.Kind.AGREEMENT, uploaded_at=timezone.now() - timedelta(days=900)
    )
    assert agreement.is_current(on)
    assert str(agreement) == ""


def test_adding_vendors_and_accesses_is_recorded(org):
    vendor = services.create_vendor(org, user=org.analyst, data={"name": "Kestrel Help Desk"})
    access = services.create_access(
        vendor, user=org.analyst, data=_data(), assets=[service(org, 3389)]
    )
    assert str(vendor) == "Kestrel Help Desk"
    assert str(access) == "Kestrel Help Desk: Remote support tool"
    assert access.next_review_on == access.last_reviewed_on + timedelta(days=90)
    assert actions(org) == ["vendors.vendor_added", "vendors.access_added"]
    added = AuditEvent.objects.get(action="vendors.access_added")
    assert added.details["assets"] == [service(org, 3389).pk]
    assert not findings.findings_of(access).exists()  # in order: nothing to fix


# --- Findings ------------------------------------------------------------------------------------


def test_an_expired_access_opens_a_finding_on_the_way_in(org):
    access = make_access(org, ports=(6379, 3389), ends=-5, owner=org.analyst)
    finding = vendor_finding(access)
    assert finding.asset == service(org, 3389)  # the way in, not Redis
    assert finding.title == (
        "Vendor access past its end date: Kestrel Help Desk (remote support tool)"
    )
    assert finding.change["source"] == "the vendor access register"
    assert finding.change["vendor_access"] == access.pk
    assert finding.change["date"] == access.ends_on.isoformat()
    assert "should have ended on" in finding.change["text"]
    assert "It reaches 2 systems." in finding.change["text"]
    assert finding.retest_due_at is None
    assert finding.retest_note.startswith("No retest")
    steps = list(finding.steps.values_list("title", flat=True))
    assert steps[0] == "Turn the access of Kestrel Help Desk off, or confirm it is still needed"
    assert finding.priority in {"immediate", "urgent", "planned", "monitor"}
    assert not Finding.objects.filter(fingerprint_id=findings.key(access, findings.UNREVIEWED))


def test_a_lapse_on_remote_access_raises_both_problems_on_the_host(org):
    rdp = Finding.objects.get(organization=org, asset=service(org, 3389))
    before = rdp.priority
    access = make_access(org, reviewed=-100)
    lapse = vendor_finding(access, findings.UNREVIEWED)
    rdp.refresh_from_db()
    for item in (rdp, lapse):
        rules = [chain["rule"] for chain in item.decision["combinations"]]
        assert RULE in rules
    chain = next(c for c in rdp.decision["combinations"] if c["rule"] == RULE)
    assert chain["with"][0]["id"] == lapse.pk
    assert lifecycle_rank(rdp.priority) >= lifecycle_rank(before)
    # A review breaks the chain: the Remote Desktop problem goes back to its own priority.
    services.record_review(
        access,
        user=org.analyst,
        decision=AccessReview.Decision.KEEP,
        confirmed=[],
        checks=6,
        ends_on=None,
        note="",
    )
    rdp.refresh_from_db()
    assert RULE not in [chain["rule"] for chain in rdp.decision.get("combinations", [])]


def lifecycle_rank(priority: str) -> int:
    return ["monitor", "planned", "urgent", "immediate"].index(priority)


def test_a_review_closes_a_late_review_and_a_new_lapse_reopens_it(org):
    Scope.objects.filter(organization=org).update(verified_until=timezone.now() + timedelta(400))
    access = make_access(org, reviewed=-100, every=90)
    finding = vendor_finding(access, findings.UNREVIEWED)
    assert finding.status == Finding.Status.OPEN
    assert "The review of" in finding.change["text"]
    assert "Nobody in your organization answers for it." in finding.change["text"]
    services.record_review(
        access,
        user=org.analyst,
        decision=AccessReview.Decision.KEEP,
        confirmed=["approved-tool", "someone-accepts"],
        checks=6,
        ends_on=today() + timedelta(days=200),
        note="Checked with the help desk.",
    )
    finding.refresh_from_db()
    access.refresh_from_db()
    assert finding.status == Finding.Status.RESOLVED
    assert finding.resolution.startswith(f"It was reviewed on {today():%Y-%m-%d}")
    assert access.last_reviewed_on == today()
    assert access.ends_on == today() + timedelta(days=200)
    review = access.reviews.get()
    assert review.checks == 6
    assert review.confirmed == ["approved-tool", "someone-accepts"]
    # Three months later nobody reviewed it again.
    later = timezone.now() + timedelta(days=95)
    assert findings.sync(access, when=later) == {
        "opened": 0,
        "reopened": 1,
        "updated": 0,
        "resolved": 0,
    }
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN
    assert finding.reopened_count == 1


def test_ending_an_access_closes_its_finding(org):
    access = make_access(org, ends=-2)
    finding = vendor_finding(access)
    services.end_access(access, user=org.analyst, note="Contract over.")
    finding.refresh_from_db()
    access.refresh_from_db()
    assert finding.status == Finding.Status.RESOLVED
    assert finding.resolution == f"The access was ended on {today():%Y-%m-%d}."
    assert access.status == VendorAccess.Status.ENDED
    assert access.ended_by == org.analyst
    assert access.end_note == "Contract over."
    assert "vendors.access_ended" in actions(org)


def test_ending_at_a_review_moves_the_end_date_to_today(org):
    access = make_access(org, ends=100, reviewed=-100)
    services.record_review(
        access,
        user=org.analyst,
        decision=AccessReview.Decision.END,
        confirmed=[],
        checks=6,
        ends_on=None,
        note="",
    )
    access.refresh_from_db()
    assert access.status == VendorAccess.Status.ENDED
    assert access.ends_on == today()
    assert access.end_note == "Ended at a review."
    assert vendor_finding(access, findings.UNREVIEWED).status == Finding.Status.RESOLVED


def test_a_later_end_date_closes_an_expired_access(org):
    access = make_access(org, ends=-2)
    data = _data(ends=30)
    services.update_access(access, data=data, assets=[service(org, 3389)])
    finding = vendor_finding(access)
    finding.refresh_from_db()
    assert finding.status == Finding.Status.RESOLVED
    assert finding.resolution == f"Its end date is now {data['ends_on']:%Y-%m-%d}."
    changed = AuditEvent.objects.get(action="vendors.access_changed")
    assert changed.details["fields"] == ["ends_on"]


def test_the_finding_moves_with_the_systems_it_reaches(org):
    access = make_access(org, ports=(3389,), ends=-2)
    finding = vendor_finding(access)
    services.update_access(access, data={}, assets=[service(org, 6379), service(org, 443)])
    finding.refresh_from_db()
    assert finding.asset == service(org, 443)  # the VPN gateway is a way in, Redis is not
    assert Finding.objects.filter(fingerprint_id=finding.fingerprint_id).count() == 1
    changed = AuditEvent.objects.filter(action="vendors.access_changed").latest("pk")
    assert changed.details["assets_removed"] == [service(org, 3389).pk]


def test_a_finding_closes_when_no_verified_system_is_left(org):
    access = make_access(org, ends=-2)
    finding = vendor_finding(access)
    Scope.objects.filter(organization=org).update(verified_until=timezone.now() - timedelta(1))
    assert findings.anchor(access) is None
    assert findings.sync(access)["resolved"] == 1
    finding.refresh_from_db()
    assert finding.resolution == "It no longer reaches any system your organization verified."


def test_a_trap_is_never_where_a_finding_lands(org):
    Asset.objects.filter(pk=service(org, 3389).pk).update(is_decoy=True)
    access = make_access(org, ports=(3389, 6379), ends=-2)
    assert vendor_finding(access).asset == service(org, 6379)


def test_a_fix_reported_elsewhere_is_undone_while_the_register_shows_the_lapse(org):
    access = make_access(org, ends=-2)
    finding = vendor_finding(access)
    Finding.objects.filter(pk=finding.pk).update(status=Finding.Status.MITIGATED)
    assert findings.sync(access)["updated"] == 1
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN
    assert finding.status_note == "Reported as fixed, but the register still shows it."


def test_an_accepted_lapse_closes_when_the_register_is_fixed(org):
    access = make_access(org, ends=-2)
    finding = vendor_finding(access)
    Finding.objects.filter(pk=finding.pk).update(status=Finding.Status.ACCEPTED)
    services.end_access(access, user=org.admin, note="")
    finding.refresh_from_db()
    assert finding.status == Finding.Status.RESOLVED
    assert not findings.close_finding(finding, "again", timezone.now())


def test_renaming_a_vendor_renames_its_findings(org):
    access = make_access(org, ends=-2)
    services.update_vendor(access.vendor, data={"name": "Kestrel IT"})
    assert vendor_finding(access).title.endswith("Kestrel IT (remote support tool)")
    assert AuditEvent.objects.get(action="vendors.vendor_changed").details["fields"] == ["name"]


def test_an_unknown_change_type_opens_nothing(org, monkeypatch):
    access = make_access(org)
    monkeypatch.setattr(findings, "definition", lambda key: None)
    rdp = service(org, 3389)
    assert findings.open_finding(access, findings.EXPIRED, rdp, when=timezone.now()) is None


# --- No retest, no report of a fix ---------------------------------------------------------------


def test_a_register_finding_is_never_retested(org, monkeypatch):
    access = make_access(org, ends=-2)
    finding = vendor_finding(access)
    lifecycle.schedule_retest(finding, now=timezone.now())
    assert finding.retest_due_at is None
    assert "vendor register" in finding.retest_note
    with pytest.raises(ValidationError, match="vendor access register"):
        engine.retest(finding, user=org.admin)
    probed = []
    monkeypatch.setattr(engine, "retest", lambda *args, **kwargs: probed.append(args))
    Finding.objects.filter(pk=finding.pk).update(retest_due_at=timezone.now() - timedelta(1))
    lifecycle.run_due_retests()
    finding.refresh_from_db()
    assert not probed
    assert finding.retest_due_at is None
    assert finding.retest_note.startswith("No retest")


def test_a_register_finding_cannot_be_reported_as_fixed(client, org):
    access = make_access(org, ends=-2)
    finding = vendor_finding(access)
    login(client, org.analyst)
    response = client.post(
        reverse("remediation:action", args=[org.slug, finding.pk]),
        {"action": "report_fixed", "note": ""},
        follow=True,
    )
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN
    assert b"closes when the access is reviewed or ended" in response.content


# --- Reminders ----------------------------------------------------------------------------------


def test_a_reminder_goes_once_to_the_person_in_charge(org, settings):
    settings.PLATFORM_URL = "https://platform.example.com"
    access = make_access(org, ends=10, owner=org.analyst)
    now = timezone.now()
    assert services.remind(access, on=today(), now=now) == "emailed"
    assert services.remind(access, on=today(), now=now) == ""
    assert len(mail.outbox) == 1
    message = mail.outbox[0]
    assert message.to == ["analyst@example.com"]
    assert "Kestrel Help Desk's remote support tool ends on" in message.subject
    link = f"https://platform.example.com/orgs/{org.slug}/vendors/access/{access.pk}/"
    assert link in message.body
    # The end date passes: a new reminder, once.
    later = today() + timedelta(days=11)
    assert services.remind(access, on=later, now=now + timedelta(days=11)) == "emailed"
    assert "past its end date" in mail.outbox[1].subject
    state, day, _ = services.last_reminder(access)
    assert (state, day) == ("expired", access.ends_on)
    event = AuditEvent.objects.filter(action="vendors.reminder").latest("pk")
    assert event.details == {"state": "expired", "date": access.ends_on.isoformat(), "emailed": 1}


def test_without_a_person_in_charge_the_administrators_are_reminded(org, member):
    second_admin, _, _ = member(role=ADMIN, org=org)
    second_admin.email = "second@example.com"
    second_admin.save()
    access = make_access(org, reviewed=-80)  # review due within two weeks
    assert services.recipients(access) == ["admin@example.com", "second@example.com"]
    assert services.remind(access, on=today(), now=timezone.now()) == "emailed"
    assert "review" in mail.outbox[0].subject.lower()
    # Someone in charge who left the organization does not get it either.
    access.owner = org.viewer
    Membership.objects.filter(user=org.viewer, organization=org).delete()
    assert services.recipients(access) == ["admin@example.com", "second@example.com"]


def test_a_training_organization_never_sends_mail(org):
    org.is_training = True
    org.save()
    access = make_access(org, ends=-1, owner=org.analyst)
    assert services.remind(access, on=today(), now=timezone.now()) == "noted"
    assert mail.outbox == []
    assert AuditEvent.objects.get(action="vendors.reminder").details["emailed"] == 0


def test_reminders_by_mail_can_be_turned_off(org, settings):
    settings.VENDOR_REMINDER_EMAILS = False
    access = make_access(org, ends=-1, owner=org.analyst)
    assert services.remind(access, on=today(), now=timezone.now()) == "noted"
    assert mail.outbox == []


def test_a_reminder_that_fails_is_tried_again(org, monkeypatch):
    access = make_access(org, ends=-1, owner=org.analyst)

    def down(self, *args, **kwargs):
        raise OSError("relay down")

    monkeypatch.setattr("django.core.mail.EmailMessage.send", down)
    assert services.remind(access, on=today(), now=timezone.now()) == ""
    access.refresh_from_db()
    assert access.reminders == {}
    monkeypatch.undo()
    assert services.remind(access, on=today(), now=timezone.now()) == "emailed"


def test_nothing_to_remind_for_an_access_in_order(org):
    access = make_access(org)
    assert services.due(access, today()) is None
    assert services.remind(access, on=today(), now=timezone.now()) == ""
    assert services.last_reminder(access) is None


def test_the_daily_check_finds_lapses_and_reminds(org, other, settings):
    assert settings.CELERY_BEAT_SCHEDULE["check-vendor-accesses"] == {
        "task": "vendors.check_accesses",
        "schedule": 24 * 60 * 60,
    }
    access = make_access(org, ends=1, owner=org.analyst)
    tomorrow = timezone.now() + timedelta(days=3)
    totals = services.check_all(now=tomorrow)
    assert totals["organizations"] == 2
    assert totals["opened"] == 1  # this organization's access expired in the meantime
    assert totals["reminders"] == 2  # one for each organization's lapsed access
    assert vendor_finding(access).status == Finding.Status.OPEN
    # Back to today: the access has not ended yet, so its finding closes, and it ends soon.
    assert tasks.check_accesses() == (
        "2 organizations, 0 opened, 0 reopened, 1 closed, 1 reminders"
    )


# --- Uploads ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "content", "message"),
    [
        ("report.docx", PDF, "Upload a PDF, PNG or JPEG file"),
        ("report.pdf", b"", "The file is empty."),
        ("report.pdf", PNG, "does not look like a PDF"),
        ("picture.png", PDF, "does not look like a PNG image"),
        ("picture.jpg", PDF, "does not look like a JPEG image"),
    ],
)
def test_an_upload_is_refused_with_a_plain_reason(org, name, content, message):
    with pytest.raises(ValidationError, match=message):
        uploads.check(SimpleUploadedFile(name, content), org)


def test_an_upload_has_a_size_limit_and_a_quota(org, settings):
    with pytest.raises(ValidationError, match="Choose a file"):
        uploads.check(None, org)
    settings.VENDOR_EVIDENCE_MAX_BYTES = 40
    with pytest.raises(ValidationError, match="larger than"):
        uploads.check(SimpleUploadedFile("big.pdf", PDF + b"x" * 40), org)
    big = SimpleUploadedFile("big.pdf", PDF + b"x" * 40)
    big.size = None  # a stream without a known size is still cut at the limit
    with pytest.raises(ValidationError, match="larger than"):
        uploads.check(big, org)
    settings.VENDOR_EVIDENCE_MAX_BYTES = 1024
    settings.VENDOR_EVIDENCE_QUOTA_BYTES = 40
    checked = uploads.check(SimpleUploadedFile("Small.PDF", PDF), org)
    assert checked.sha256 == hashlib.sha256(PDF).hexdigest()
    assert checked.file_name == "Small.pdf"
    assert checked.size == len(PDF)
    vendor = services.create_vendor(org, user=org.admin, data={"name": "V"})
    services.upload_evidence(
        vendor, user=org.admin, kind="soc2", title="t", covers_until=None, checked=checked
    )
    with pytest.raises(ValidationError, match="already keeps"):
        uploads.check(SimpleUploadedFile("again.pdf", PDF), org)
    assert uploads.megabytes(5 * 1024 * 1024) == "5 MB"


@pytest.mark.parametrize(
    ("name", "safe"),
    [
        ("../../etc/passwd.pdf", "passwd.pdf"),
        ("D:\\vendor files\\SOC 2 report.pdf", "SOC 2 report.pdf"),
        ('quote" and; semicolon.pdf', "quote_ and_ semicolon.pdf"),
        ("..hidden...pdf", "hidden.pdf"),
        (".pdf", "evidence.pdf"),
        ("x" * 300 + ".pdf", "x" * 96 + ".pdf"),
        ("informe-ñandú.pdf", "informe-_and.pdf"),
    ],
)
def test_the_name_of_an_upload_is_made_safe(name, safe):
    assert uploads.safe_name(name, ".pdf") == safe


@pytest.mark.parametrize(
    ("value", "secret"),
    [
        ("svc-harborlight-maintenance-vpn-account", False),
        ("Remote support tool, device ID 418 220 731", False),
        ("123e4567-e89b-12d3-a456-426614174000", False),
        ("AKIAIOSFODNN7EXAMPLE", True),
        ("ghp_" + "a" * 36, True),
        ("-----BEGIN OPENSSH PRIVATE KEY-----", True),
        ("password: hunter2", True),
        ("sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc", True),
        ("Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZg==", True),
    ],
)
def test_a_secret_is_never_kept_where_a_name_belongs(value, secret):
    assert forms.looks_secret(value) is secret


# --- Pages and permissions ------------------------------------------------------------------------


def test_the_register_page(client, org):
    make_access(org, ends=-2, owner=org.analyst)
    make_access(org, ports=(6379,), name="Ledgerline Payments", method="api_key")
    login(client, org.viewer)
    response = client.get(url("overview", org))
    assert response.status_code == 200
    page = response.content.decode()
    assert "Past its end date" in page
    assert "Kestrel Help Desk" in page
    assert "Ways in with no vendor recorded" in page
    assert "192.0.2.10:443/tcp" in page  # the VPN gateway: a way in nobody recorded
    assert "Add a vendor" not in page  # a viewer reads only
    assert [row["asset"] for row in response.context["unclaimed"]] == [service(org, 443)]
    assert response.context["counts"]["expired"] == 1


def test_the_menu_has_the_register(rf, org):
    request = rf.get("/")
    request.organization = org
    groups = {group["group"]: group for group in navigation.organization_menu(request)}
    labels = [link["label"] for link in groups["What is exposed"]["links"]]
    assert labels.index("Vendor access") == labels.index("Cloud accounts") + 1


def test_adding_a_vendor_through_the_form(client, org):
    login(client, org.analyst)
    assert client.get(url("vendor_new", org)).status_code == 200
    response = client.post(
        url("vendor_new", org),
        {"name": "  Kestrel   Help Desk ", "service": "Help desk", "contact": "", "notes": ""},
    )
    vendor = Vendor.objects.get(organization=org)
    assert vendor.name == "Kestrel Help Desk"
    assert response.url == url("vendor", org, vendor.pk)
    again = client.post(url("vendor_new", org), {"name": "kestrel help desk"})
    assert again.status_code == 400
    assert b"already in the register" in again.content
    secret = client.post(url("vendor_new", org), {"name": "Other", "notes": "password=abc"})
    assert secret.status_code == 400
    edit = client.post(url("vendor_edit", org, vendor.pk), {"name": "Kestrel IT", "service": ""})
    assert edit.status_code == 302
    vendor.refresh_from_db()
    assert vendor.name == "Kestrel IT"
    assert vendor.service == ""
    assert client.get(url("vendor_edit", org, vendor.pk)).status_code == 200
    assert client.get(url("vendor", org, vendor.pk)).status_code == 200


def _access_post(org, chosen, **changes):
    on = today()
    data = {
        "vendor": chosen.pk,
        "method": "vpn",
        "purpose": "Monthly patching",
        "account": "svc-harborlight",
        "assets": [service(org, 443).pk],
        "owner": org.analyst.pk,
        "starts_on": f"{on - timedelta(days=30):%Y-%m-%d}",
        "ends_on": f"{on + timedelta(days=300):%Y-%m-%d}",
        "review_every": 90,
        "last_reviewed_on": f"{on:%Y-%m-%d}",
    }
    data.update(changes)
    return data


def test_recording_an_access_through_the_form(client, org):
    vendor = services.create_vendor(org, user=org.admin, data={"name": "Harborlight"})
    login(client, org.analyst)
    page = client.get(url("access_new", org) + f"?vendor={vendor.pk}&asset={service(org, 443).pk}")
    assert page.status_code == 200
    assert page.context["form"].initial == {"vendor": vendor.pk, "assets": [service(org, 443).pk]}
    groups = {group["key"]: group for group in page.context["groups"]}
    assert [item["asset"] for item in groups["ways_in"]["items"]] == [
        service(org, 443),
        service(org, 3389),
    ]
    assert groups["ways_in"]["checked"] == 1
    assert set(groups) == {"ways_in", "services"}
    response = client.post(url("access_new", org), _access_post(org, vendor))
    access = VendorAccess.objects.get(organization=org)
    assert response.url == url("access", org, access.pk)
    assert access.owner == org.analyst
    assert list(access.assets.all()) == [service(org, 443)]
    assert "vendors.access_added" in actions(org)
    detail = client.get(url("access", org, access.pk))
    assert detail.status_code == 200
    assert b"What a review checks" in detail.content
    assert detail.context["reached"][0]["way_in"] is True
    edit = client.post(
        url("access_edit", org, access.pk),
        _access_post(org, vendor, purpose="Quarterly patching", vendor=""),
    )
    assert edit.status_code == 302
    access.refresh_from_db()
    assert access.purpose == "Quarterly patching"
    assert access.vendor == vendor
    assert client.get(url("access_edit", org, access.pk)).status_code == 200


@pytest.mark.parametrize(
    ("changes", "field"),
    [
        ({"account": "AKIAIOSFODNN7EXAMPLE"}, "account"),
        ({"ends_on": "2000-01-01"}, "ends_on"),
        ({"last_reviewed_on": "2999-01-01"}, "last_reviewed_on"),
        ({"assets": []}, "assets"),
        ({"vendor": ""}, "vendor"),
        ({"owner": "viewer"}, "owner"),
    ],
)
def test_the_access_form_refuses_what_does_not_belong(client, org, other, changes, field):
    vendor = services.create_vendor(org, user=org.admin, data={"name": "Harborlight"})
    if changes.get("owner") == "viewer":
        changes = {"owner": org.viewer.pk}  # a viewer cannot review it
    login(client, org.analyst)
    response = client.post(url("access_new", org), _access_post(org, vendor, **changes))
    assert response.status_code == 400
    assert field in response.context["form"].errors
    assert not VendorAccess.objects.filter(organization=org).exists()


def test_systems_and_vendors_of_another_organization_cannot_be_chosen(client, org, other):
    vendor = services.create_vendor(org, user=org.admin, data={"name": "Harborlight"})
    theirs = Asset.objects.get(organization=other, port=3389)
    login(client, org.analyst)
    response = client.post(url("access_new", org), _access_post(org, vendor, assets=[theirs.pk]))
    assert "assets" in response.context["form"].errors
    response = client.post(url("access_new", org), _access_post(org, other.vendor))
    assert "vendor" in response.context["form"].errors
    page = client.get(url("access_new", org) + f"?vendor={other.vendor.pk}&asset={theirs.pk}")
    assert page.context["form"].initial == {}


def test_recording_a_review(client, org):
    access = make_access(org, ends=-2, reviewed=-100)
    login(client, org.analyst)
    page = client.get(url("access_review", org, access.pk))
    assert page.status_code == 200
    items = vendor_access.method("remote_support").review
    assert [item.id for item in page.context["form"].items] == [item.id for item in items]
    for item in items:
        assert escape(item.text) in page.content.decode()
    late = client.post(
        url("access_review", org, access.pk), {"decision": "keep", "confirmed": ["approved-tool"]}
    )
    assert late.status_code == 400  # past its end date: a new one is needed to keep it
    past = client.post(
        url("access_review", org, access.pk), {"decision": "keep", "ends_on": "2000-01-01"}
    )
    assert "ends_on" in past.context["form"].errors
    unknown = client.post(
        url("access_review", org, access.pk), {"decision": "keep", "confirmed": ["no-such-check"]}
    )
    assert "confirmed" in unknown.context["form"].errors
    new_end = today() + timedelta(days=90)
    response = client.post(
        url("access_review", org, access.pk),
        {
            "decision": "keep",
            "confirmed": ["approved-tool", "second-factor"],
            "ends_on": f"{new_end:%Y-%m-%d}",
            "note": "Checked with the help desk.",
        },
    )
    assert response.status_code == 302
    access.refresh_from_db()
    assert access.ends_on == new_end
    assert access.last_reviewed_on == today()
    assert vendor_finding(access).status == Finding.Status.RESOLVED
    detail = client.get(url("access", org, access.pk))
    assert detail.context["reviews"][0].confirmed_texts[0] == items[0].text
    ended = client.post(url("access_review", org, access.pk), {"decision": "end", "note": ""})
    assert ended.status_code == 302
    access.refresh_from_db()
    assert not access.is_active
    assert client.get(url("access_review", org, access.pk)).status_code == 302
    assert client.get(url("access_edit", org, access.pk)).status_code == 302


def test_ending_an_access_from_its_page(client, org):
    access = make_access(org, ends=-2)
    login(client, org.analyst)
    too_long = client.post(url("access_end", org, access.pk), {"note": "x" * 400}, follow=True)
    assert b"The note is too long." in too_long.content
    client.post(url("access_end", org, access.pk), {"note": "Turned off on the VPN."})
    access.refresh_from_db()
    assert access.status == VendorAccess.Status.ENDED
    again = client.post(url("access_end", org, access.pk), {"note": ""}, follow=True)
    assert b"had already ended" in again.content


@pytest.mark.parametrize(
    ("name", "method"),
    [
        ("vendor_new", "post"),
        ("access_new", "post"),
    ],
)
def test_a_viewer_cannot_change_the_register(client, org, name, method):
    login(client, org.viewer)
    assert getattr(client, method)(url(name, org), {}).status_code == 403


def test_a_viewer_cannot_touch_an_access_or_a_file(client, org):
    access = make_access(org, ends=-2)
    evidence = _upload(org, access.vendor)
    login(client, org.viewer)
    for name, args in (
        ("vendor_edit", [access.vendor.pk]),
        ("evidence_upload", [access.vendor.pk]),
        ("access_edit", [access.pk]),
        ("access_review", [access.pk]),
        ("access_end", [access.pk]),
        ("evidence_delete", [evidence.pk]),
    ):
        assert client.post(url(name, org, *args), {}).status_code == 403, name
    assert client.get(url("evidence_download", org, evidence.pk)).status_code == 403
    page = client.get(url("vendor", org, access.vendor.pk))
    assert b"Download" not in page.content
    assert b"Upload a file" not in page.content


def test_nothing_of_another_organization_can_be_reached(client, org, other):
    login(client, org.admin)
    for name, args in (
        ("vendor", [other.vendor.pk]),
        ("vendor_edit", [other.vendor.pk]),
        ("access", [other.access.pk]),
        ("access_edit", [other.access.pk]),
        ("access_review", [other.access.pk]),
        ("evidence_download", [other.evidence.pk]),
    ):
        assert client.get(url(name, org, *args)).status_code == 404, name
    for name, args in (
        ("access_end", [other.access.pk]),
        ("evidence_upload", [other.vendor.pk]),
        ("evidence_delete", [other.evidence.pk]),
    ):
        assert client.post(url(name, org, *args), {}).status_code == 404, name
    page = client.get(url("overview", org))
    assert b"Elsewhere Ltd" not in page.content
    assert other.access.status == VendorAccess.Status.ACTIVE
    assert VendorEvidence.objects.filter(pk=other.evidence.pk).exists()
    # Their lapse is their finding: none of it shows here.
    assert not Finding.objects.filter(organization=org, fingerprint_id__startswith="change:vendor")
    assert forms.reachable_assets(org).filter(organization=other).count() == 0
    assert set(forms.owners(org)) == {org.admin, org.analyst}


# --- Evidence -----------------------------------------------------------------------------------


def _upload(org, vendor, **extra) -> VendorEvidence:
    return services.upload_evidence(
        vendor,
        user=org.admin,
        kind=extra.pop("kind", VendorEvidence.Kind.SOC2),
        title=extra.pop("title", "SOC 2 Type II report"),
        covers_until=extra.pop("covers_until", None),
        checked=uploads.Checked(
            PDF, "report.pdf", "application/pdf", hashlib.sha256(PDF).hexdigest()
        ),
    )


def test_uploading_and_downloading_a_file(client, org):
    vendor = services.create_vendor(org, user=org.admin, data={"name": "Ledgerline"})
    login(client, org.analyst)
    response = client.post(
        url("evidence_upload", org, vendor.pk),
        {
            "kind": "soc2",
            "title": "SOC 2 Type II report",
            "covers_until": f"{today() + timedelta(days=100):%Y-%m-%d}",
            "file": SimpleUploadedFile("../SOC2 report.pdf", PDF),
        },
    )
    assert response.status_code == 302
    evidence = VendorEvidence.objects.get(vendor=vendor)
    assert bytes(evidence.content) == PDF
    assert evidence.file_name == "SOC2 report.pdf"
    assert evidence.sha256 == hashlib.sha256(PDF).hexdigest()
    download = client.get(url("evidence_download", org, evidence.pk))
    assert download.content == PDF
    assert download["Content-Type"] == "application/octet-stream"
    assert download["Content-Disposition"] == 'attachment; filename="SOC2 report.pdf"'
    assert download["Content-Security-Policy"] == "default-src 'none'; sandbox"
    assert download["X-Content-Type-Options"] == "nosniff"
    assert download["Cache-Control"] == "private, no-store"
    assert actions(org)[-2:] == ["vendors.evidence_uploaded", "vendors.evidence_downloaded"]
    page = client.get(url("vendor", org, vendor.pk))
    assert page.context["evidence"][0].current is True
    assert b"Current" in page.content


def test_a_refused_upload_says_why(client, org):
    vendor = services.create_vendor(org, user=org.admin, data={"name": "Ledgerline"})
    login(client, org.analyst)
    response = client.post(
        url("evidence_upload", org, vendor.pk),
        {"kind": "soc2", "title": "Report", "file": SimpleUploadedFile("report.exe", PDF)},
        follow=True,
    )
    assert b"Upload a PDF, PNG or JPEG file" in response.content
    assert not VendorEvidence.objects.exists()


def test_uploads_are_rate_limited(client, org, settings):
    settings.VENDOR_EVIDENCE_UPLOADS_PER_HOUR = 1
    vendor = services.create_vendor(org, user=org.admin, data={"name": "Ledgerline"})
    login(client, org.analyst)
    for _ in range(2):
        response = client.post(
            url("evidence_upload", org, vendor.pk),
            {"kind": "soc2", "title": "Report", "file": SimpleUploadedFile("r.pdf", PDF)},
            follow=True,
        )
    assert VendorEvidence.objects.count() == 1
    assert b"Too many uploads this hour" in response.content


def test_only_an_administrator_deletes_a_file(client, org):
    vendor = services.create_vendor(org, user=org.admin, data={"name": "Ledgerline"})
    evidence = _upload(org, vendor)
    login(client, org.analyst)
    assert client.post(url("evidence_delete", org, evidence.pk)).status_code == 403
    login(client, org.admin)
    response = client.post(url("evidence_delete", org, evidence.pk))
    assert response.url == url("vendor", org, vendor.pk)
    assert not VendorEvidence.objects.exists()
    deleted = AuditEvent.objects.get(action="vendors.evidence_deleted")
    assert deleted.details["sha256"] == hashlib.sha256(PDF).hexdigest()


# --- Reports and the finding page ---------------------------------------------------------------


def test_the_register_counts_as_evidence(org):
    on_time = make_access(org, ports=(443,), name="Harborlight", method="vpn")
    make_access(org, ends=-2)  # lapsed: its finding is the gap, not listed here
    ledgerline = services.create_vendor(org, user=org.admin, data={"name": "Ledgerline"})
    old = _upload(org, ledgerline, covers_until=today() - timedelta(days=1), title="Old report")
    current = _upload(org, ledgerline, covers_until=today() + timedelta(days=10), title="New")
    _upload(org, ledgerline, kind=VendorEvidence.Kind.AGREEMENT, title="Agreement")
    _upload(org, ledgerline, kind=VendorEvidence.Kind.OTHER, title="Brochure")
    stale = services.create_vendor(org, user=org.admin, data={"name": "Stale"})
    _upload(org, stale, covers_until=today() - timedelta(days=5), title="Stale report")
    items = list(reports.vendor_evidence(org))
    kinds = [
        (side, item["type"], item.get("title") or item["vendor"], keys[0])
        for side, item, _, keys in items
    ]
    assert kinds == [
        ("met", "vendor_access", "Harborlight", "vendor-register"),
        ("met", "vendor_evidence", "New", "vendor-assurance"),
        ("met", "vendor_evidence", "Agreement", "vendor-agreement"),
        ("gaps", "vendor_evidence", "Stale report", "vendor-assurance"),
    ]
    assert items[0][1]["id"] == on_time.pk
    assert "content" not in items[1][1]
    assert items[1][1]["id"] == current.pk != old.pk
    found = reports.evidence(org)
    assert any(item.get("type") == "vendor_access" for item in found["cis"][15]["met"])
    assert any(item.get("type") == "vendor_evidence" for item in found["csf"]["GV.SC-05"]["met"])
    assert any(item.get("type") == "vendor_evidence" for item in found["csf"]["GV.SC-07"]["gaps"])


def test_the_finding_page_of_a_lapse_points_to_the_register(client, org):
    access = make_access(org, ends=-2)
    finding = vendor_finding(access)
    login(client, org.analyst)
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk]))
    content = page.content.decode()
    assert "Open the vendor access" in content
    assert "What the register shows" in content
    assert "Close it in the register" in content
    assert "Retest this finding" not in content
    assert "Update status" not in content
    assert page.context["vendor_access"]["access"] == access


def test_the_finding_page_of_a_way_in_lists_its_vendors(client, org):
    make_access(org, name="Kestrel Help Desk")
    rdp = Finding.objects.get(organization=org, asset=service(org, 3389))
    redis = Finding.objects.get(organization=org, asset=service(org, 6379))
    login(client, org.analyst)
    page = client.get(reverse("remediation:detail", args=[org.slug, rdp.pk])).content.decode()
    assert "Vendors who reach this system" in page
    assert "Kestrel Help Desk" in page
    assert f"?asset={service(org, 3389).pk}" in page
    other_page = client.get(reverse("remediation:detail", args=[org.slug, redis.pk]))
    assert other_page.context["vendor_access"] is None
    # The access of a finding whose access is gone.
    Finding.objects.filter(pk=rdp.pk).update(fingerprint_id="change:vendor-access-expired:999")
    rdp.refresh_from_db()
    assert findings.on_finding_page(rdp) == {"recorded": True, "access": None}


# --- Training -----------------------------------------------------------------------------------


def test_the_training_register(member):
    user, org, _ = member(name=DEFAULT_NAMES["logistics"], is_training=True)
    verified_scope(org, "192.0.2.0/24")
    verified_scope(org, "198.51.100.0/24")
    verified_scope(org, "example.com", kind=Scope.Kind.DOMAIN)
    run_import(org, list(LOGISTICS_SERVICES), source="inventory")
    Asset.objects.create(
        organization=org,
        kind=Asset.Kind.HOSTNAME,
        identifier="shop.example.com",
        first_seen=timezone.now(),
        last_seen=timezone.now(),
        scope=Scope.objects.get(organization=org, kind=Scope.Kind.DOMAIN),
    )
    Asset.objects.create(  # the cold-room gateway, as the recorded cloud account reports it
        organization=org,
        kind=Asset.Kind.IP,
        identifier="203.0.113.20",
        ip="203.0.113.20",
        first_seen=timezone.now(),
        last_seen=timezone.now(),
        scope=verified_scope(org, "203.0.113.0/24"),
    )
    local_mode._add_vendors(user)
    assert not training.record_training_vendors(org, user)  # once
    names = list(Vendor.objects.filter(organization=org).values_list("name", flat=True))
    assert names == [
        "Coldchain Refrigeration",
        "Harborlight IT Services",
        "Kestrel Help Desk",
        "Ledgerline Payments",
        "Quillmate Assistant",
    ]
    states = {
        access.vendor.name + " " + access.method: access.state()
        for access in VendorAccess.objects.filter(organization=org)
    }
    assert states == {
        "Harborlight IT Services vpn": "expired",
        "Harborlight IT Services remote_support": "ended",
        "Kestrel Help Desk remote_support": "overdue",
        "Ledgerline Payments api_key": "ok",
        "Coldchain Refrigeration shared_account": "ending",
        "Quillmate Assistant ai_agent": "ok",
    }
    register = Finding.objects.filter(organization=org)
    expired = register.get(fingerprint_id__startswith="change:vendor-access-expired")
    assert expired.asset.endpoint == "192.0.2.10:443/tcp"
    late = register.get(fingerprint_id__startswith="change:vendor-access-unreviewed")
    assert RULE in [chain["rule"] for chain in late.decision["combinations"]]
    assert mail.outbox == []
    reminded = AuditEvent.objects.filter(organization=org, action="vendors.reminder")
    assert sorted(event.details["state"] for event in reminded) == ["ending", "expired", "overdue"]
    files = VendorEvidence.objects.filter(organization=org)
    assert files.count() == 2
    for item in files:
        content = bytes(item.content)
        assert content.startswith(b"%PDF-1.4")
        assert b"Training file: not a real report" in content
        assert content.rstrip().endswith(b"%%EOF")
        assert item.sha256 == hashlib.sha256(content).hexdigest()
    review = AccessReview.objects.get(access__organization=org)
    assert set(review.confirmed) <= set(vendor_access.method("api_key").item_ids)


# --- AI tools and connected apps ---------------------------------------------------------------


def _agent_data(vendor, **changes):
    on = timezone.localdate()
    return {
        "vendor": vendor.pk,
        "method": "ai_agent",
        "purpose": "Answers the shared mailbox",
        "account": "assistant-mailbox",
        "other_systems": "Shared mailbox",
        "can": ["read", "send"],
        "acts_alone": "on",
        "starts_on": on.isoformat(),
        "ends_on": (on + timedelta(days=90)).isoformat(),
        "review_every": 90,
        "last_reviewed_on": on.isoformat(),
        **changes,
    }


def test_an_agent_may_reach_only_systems_outside_the_inventory(client, member):
    user, org, _ = member("analyst")
    client.force_login(user)
    vendor = Vendor.objects.create(organization=org, name="Made-up assistant")
    url = reverse("vendors:access_new", args=[org.slug])
    page = client.post(url, _agent_data(vendor, other_systems=""))
    assert page.status_code == 400
    assert "or name it below" in page.content.decode()
    key = "sk-" + "a1b2c3d4" * 4
    assert client.post(url, _agent_data(vendor, other_systems=key)).status_code == 400
    assert client.post(url, _agent_data(vendor, can=["fly"])).status_code == 400
    assert not VendorAccess.objects.exists()
    assert client.post(url, _agent_data(vendor)).status_code == 302
    access = VendorAccess.objects.get()
    assert access.is_unwatched
    body = client.get(reverse("vendors:access", args=[org.slug, access.pk])).content.decode()
    assert "Acts alone" in body
    assert "Read, Send messages, without asking a person" in body
    assert (
        "Nobody</span>" in client.get(reverse("vendors:overview", args=[org.slug])).content.decode()
    )


@pytest.mark.parametrize(
    ("can", "alone", "expected"),
    [(["read"], True, False), (["run"], False, False), (["run"], True, True), ([], True, False)],
)
def test_only_what_nobody_can_take_back_is_a_warning(can, alone, expected):
    assert VendorAccess(can=can, acts_alone=alone).is_unwatched is expected


def test_a_late_agent_without_a_system_is_reminded_and_opens_nothing(make_org):
    org = make_org()
    vendor = Vendor.objects.create(organization=org, name="Made-up assistant")
    on = timezone.localdate()
    access = VendorAccess.objects.create(
        organization=org,
        vendor=vendor,
        method="connected_app",
        purpose="Calendar",
        other_systems="Calendar",
        starts_on=on - timedelta(days=200),
        ends_on=on + timedelta(days=100),
        last_reviewed_on=on - timedelta(days=150),
    )
    assert findings.sync(access) == {"opened": 0, "reopened": 0, "updated": 0, "resolved": 0}
    assert access.state() == "overdue"
