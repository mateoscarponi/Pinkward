from datetime import timedelta

import pytest
from django.contrib.admin.sites import AdminSite
from django.core.management import call_command
from django.test import RequestFactory
from django.utils import timezone

from core.admin import AuditEventAdmin
from core.audit import client_ip, record
from core.models import AuditEvent

pytestmark = pytest.mark.django_db


def test_record_captures_actor_ip_and_target(make_user, make_org):
    user = make_user()
    org = make_org()
    request = RequestFactory().get("/", REMOTE_ADDR="198.51.100.7")
    request.user = user
    event = record("example.action", request=request, organization=org, target=org, count=3)
    assert event.actor == user
    assert event.ip_address == "198.51.100.7"
    assert (event.target_type, event.target_id) == ("orgs.organization", str(org.pk))
    assert event.details == {"count": 3}


def test_invalid_remote_addr_is_ignored():
    assert client_ip(RequestFactory().get("/", REMOTE_ADDR="not-an-ip")) is None
    assert client_ip(None) is None


def test_details_are_made_json_safe():
    event = record("example.action", items={1, 2}, when=timezone.now(), nested={"a": (1, 2)})
    assert sorted(event.details["items"]) == [1, 2]
    assert isinstance(event.details["when"], str)
    assert event.details["nested"] == {"a": [1, 2]}


def test_purge_removes_only_expired_events():
    old = record("old.event")
    AuditEvent.objects.filter(pk=old.pk).update(created_at=timezone.now() - timedelta(days=400))
    recent = record("recent.event")
    call_command("purge_audit_events", days=180)
    assert not AuditEvent.objects.filter(pk=old.pk).exists()
    assert AuditEvent.objects.filter(pk=recent.pk).exists()
    # The purge leaves an anchor, so the remaining chain still verifies (ADR 0008).
    assert set(AuditEvent.objects.values_list("action", flat=True)) == {
        "recent.event",
        "audit.anchor",
    }


def test_audit_log_is_read_only_in_admin(make_user):
    admin = AuditEventAdmin(AuditEvent, AdminSite())
    request = RequestFactory().get("/")
    request.user = make_user(is_staff=True, is_superuser=True)
    assert not admin.has_add_permission(request)
    assert not admin.has_change_permission(request)
    assert not admin.has_delete_permission(request)
