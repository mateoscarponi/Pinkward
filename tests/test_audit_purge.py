"""Audit retention is applied every day by the scheduler, never as "delete everything"."""

from datetime import timedelta

import pytest
from django.conf import settings
from django.core.management import call_command
from django.utils import timezone

from core.audit import purge_expired, record
from core.models import AuditEvent
from core.tasks import purge_audit_events

pytestmark = pytest.mark.django_db


def _event(days_old: int) -> AuditEvent:
    event = record("test.event")
    AuditEvent.objects.filter(pk=event.pk).update(
        created_at=timezone.now() - timedelta(days=days_old)
    )
    return event


def test_the_purge_is_scheduled_daily():
    entry = next(
        e for e in settings.CELERY_BEAT_SCHEDULE.values() if e["task"] == "core.purge_audit_events"
    )
    assert entry["schedule"] == 24 * 60 * 60


def test_the_scheduled_purge_applies_the_retention_period(settings):
    settings.AUDIT_RETENTION_DAYS = 180
    _event(400)
    recent = _event(10)
    assert purge_audit_events() == 1
    assert list(AuditEvent.objects.exclude(action="audit.anchor").values_list("pk", flat=True)) == [
        recent.pk
    ]


@pytest.mark.parametrize("days", [0, -5])
def test_zero_or_negative_retention_keeps_every_event(settings, days):
    settings.AUDIT_RETENTION_DAYS = days
    _event(4000)
    assert purge_expired() == 0
    assert purge_audit_events() == 0
    assert AuditEvent.objects.count() == 1


def test_the_command_refuses_to_purge_everything(capsys):
    _event(4000)
    call_command("purge_audit_events", days=0)
    assert AuditEvent.objects.count() == 1
    assert "every audit event is kept" in capsys.readouterr().out
