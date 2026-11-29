from datetime import UTC, datetime, timedelta

import pytest
from django.core import mail
from django.core.exceptions import PermissionDenied, ValidationError
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from inventory.importers import Row
from inventory.services import run_import
from notices import workflow
from notices.models import Notice
from orgs.models import Membership, Organization
from remediation.models import Finding
from tests.test_inventory_import import verified_scope

pytestmark = pytest.mark.django_db
T1 = datetime(2026, 11, 1, 6, 0, tzinfo=UTC)
T2 = datetime(2026, 11, 15, 6, 0, tzinfo=UTC)


@pytest.fixture
def cert(member, make_user):
    """A CERT with an author (analyst) and a second administrator."""
    author, org, _ = member(role=Membership.Role.ANALYST, kind=Organization.Kind.CERT)
    approver = make_user()
    Membership.objects.create(user=approver, organization=org, role=Membership.Role.ADMIN)
    verified_scope(org, "192.0.2.0/24")
    run_import(
        org,
        [Row(ip="192.0.2.10", port=502, protocol="modbus", observed_at=T1)],
        source="shadowserver",
        complete_snapshot=True,
    )
    return org, author, approver, Finding.objects.get(organization=org)


def draft(org, author, finding, **extra):
    return workflow.create_draft(
        org,
        findings=[finding],
        recipient_email="abuse@example.org",
        contact_source=Notice.ContactSource.RDAP_ABUSE,
        contact_detail="https://rdap.example/ entity ABUSE-1",
        user=author,
        **extra,
    )


def test_draft_renders_a_fixed_safe_template(cert):
    org, author, _, finding = cert
    notice = draft(org, author, finding, note="Please call us if you need help.")
    assert notice.subject.startswith("[TLP:AMBER+STRICT] Exposure notice EXP-")
    assert "192.0.2.10:502/tcp" in notice.body
    assert "Remove the device from the public internet" in notice.body
    assert "We have not accessed, tested or changed these systems" in notice.body
    assert "Please call us if you need help." in notice.body
    assert "&#x27;" not in notice.body
    assert "&amp;" not in notice.body


def test_findings_from_other_organizations_are_refused(cert, member):
    org, author, _, _ = cert
    _, other_org, _ = member()
    verified_scope(other_org, "198.51.100.0/24")
    run_import(
        other_org,
        [Row(ip="198.51.100.5", port=502, protocol="modbus", observed_at=T1)],
        source="inventory",
    )
    foreign = Finding.objects.get(organization=other_org)
    with pytest.raises(PermissionDenied):
        draft(org, author, foreign)


def test_two_person_rule_and_full_lifecycle(cert):
    org, author, approver, finding = cert
    notice = draft(org, author, finding)
    with pytest.raises(ValidationError):
        workflow.send(notice, user=approver)  # not approved yet
    workflow.submit(notice, user=author)
    with pytest.raises(PermissionDenied):
        workflow.approve(notice, approver=author)
    workflow.approve(notice, approver=approver)
    workflow.send(notice, user=approver)
    assert len(mail.outbox) == 1
    message = mail.outbox[0]
    assert message.to == ["abuse@example.org"]
    assert message.subject == notice.subject
    assert message.extra_headers["X-Exposure-Notice"] == notice.reference
    workflow.acknowledge(notice, user=author)
    notice.refresh_from_db()
    assert notice.status == Notice.Status.ACKNOWLEDGED
    actions = set(AuditEvent.objects.values_list("action", flat=True))
    assert {"notice.drafted", "notice.submitted", "notice.approved", "notice.sent"} <= actions


def test_sending_is_rate_limited_per_recipient(cert, settings):
    settings.NOTICE_DAILY_LIMIT_PER_RECIPIENT = 1
    org, author, approver, finding = cert
    for expected_ok in (True, False):
        notice = draft(org, author, finding)
        workflow.submit(notice, user=author)
        workflow.approve(notice, approver=approver)
        if expected_ok:
            workflow.send(notice, user=approver)
        else:
            with pytest.raises(ValidationError, match="limit"):
                workflow.send(notice, user=approver)
    assert len(mail.outbox) == 1


def test_notice_closes_as_remediated_when_findings_resolve(cert):
    org, author, approver, finding = cert
    notice = draft(org, author, finding)
    workflow.submit(notice, user=author)
    workflow.approve(notice, approver=approver)
    workflow.send(notice, user=approver)
    run_import(org, [], source="shadowserver", complete_snapshot=True)  # service gone
    notice.refresh_from_db()
    assert notice.status == Notice.Status.CLOSED
    assert notice.outcome == Notice.Outcome.REMEDIATED


def test_unanswered_notices_expire(cert, settings):
    org, author, approver, finding = cert
    notice = draft(org, author, finding)
    workflow.submit(notice, user=author)
    workflow.approve(notice, approver=approver)
    workflow.send(notice, user=approver)
    Notice.objects.filter(pk=notice.pk).update(sent_at=timezone.now() - timedelta(days=120))
    assert workflow.refresh_outcomes() == 1
    notice.refresh_from_db()
    assert notice.outcome == Notice.Outcome.EXPIRED


def test_cancel_and_reject(cert):
    org, author, approver, finding = cert
    notice = draft(org, author, finding)
    workflow.submit(notice, user=author)
    workflow.reject(notice, reviewer=approver)
    notice.refresh_from_db()
    assert notice.status == Notice.Status.DRAFT
    workflow.cancel(notice, user=author)
    notice.refresh_from_db()
    assert notice.outcome == Notice.Outcome.CANCELLED


def test_views_enforce_roles(client, cert):
    org, author, approver, finding = cert
    client.force_login(author)
    response = client.post(
        reverse("notices:new", args=[org.slug]),
        {
            "findings": [finding.pk],
            "recipient_email": "abuse@example.org",
            "contact_source": "manual",
            "tlp": "TLP:AMBER+STRICT",
        },
    )
    notice = Notice.objects.get()
    assert response.status_code == 302
    action_url = reverse("notices:action", args=[org.slug, notice.pk])
    client.post(action_url, {"action": "submit"})
    assert client.post(action_url, {"action": "approve"}).status_code == 403  # analyst
    client.force_login(approver)
    client.post(action_url, {"action": "approve"})
    client.post(action_url, {"action": "send"})
    notice.refresh_from_db()
    assert notice.status == Notice.Status.SENT
    page = client.get(reverse("notices:detail", args=[org.slug, notice.pk]))
    assert b"Exposure notice" in page.content


def test_new_notice_form_is_prefilled_from_contact_lookup(client, cert, monkeypatch):
    org, author, _, finding = cert
    from notices import contacts

    monkeypatch.setattr(
        contacts,
        "discover",
        lambda ip, hostname="": [contacts.Contact("abuse@example.org", "rdap_abuse", "rdap")],
    )
    client.force_login(author)
    page = client.get(reverse("notices:contacts", args=[org.slug, finding.pk])).content.decode()
    assert "abuse@example.org" in page
    form = client.get(
        reverse("notices:new", args=[org.slug]),
        {"finding": finding.pk, "recipient": "abuse@example.org", "source": "rdap_abuse"},
    ).content.decode()
    assert 'value="abuse@example.org"' in form


def test_refresh_task_runs():
    from notices.tasks import refresh_notice_outcomes

    assert refresh_notice_outcomes() == 0
