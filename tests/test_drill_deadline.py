"""Drills not confirmed within 24 hours count as missed, whichever channel reports the alert and
whether or not anyone opened the drills page."""

from datetime import timedelta

import pytest
from django.conf import settings
from django.utils import timezone

from core.models import AuditEvent
from drills import services, syslog
from drills.models import Drill
from drills.tasks import expire_overdue
from tests.test_drill_syslog import LOOPBACK
from tests.test_drill_syslog import drill as drill  # the fixture

pytestmark = pytest.mark.django_db


def _age(drill, hours):
    Drill.objects.filter(pk=drill.pk).update(launched_at=timezone.now() - timedelta(hours=hours))
    drill.refresh_from_db()


@pytest.mark.parametrize("source", [Drill.Source.WEBHOOK, Drill.Source.MANUAL])
def test_an_alert_after_the_deadline_is_kept_but_never_counts(drill, source):
    _age(drill, 30)

    services.confirm(drill, detected=True, source=source)

    drill.refresh_from_db()
    assert drill.status == Drill.Status.MISSED
    assert drill.detected_at is None
    event = AuditEvent.objects.get(action="drill.late_alert")
    assert event.details["source"] == source


def test_a_missed_drill_stays_missed(drill):
    services.confirm(drill, detected=False, source=Drill.Source.MANUAL)
    services.confirm(drill, detected=True, source=Drill.Source.WEBHOOK)
    drill.refresh_from_db()
    assert drill.status == Drill.Status.MISSED


def test_a_late_syslog_alert_is_not_counted_even_before_any_expiry(drill):
    _age(drill, 48)  # still "launched": nobody opened the page and the hourly job has not run
    message = f"<134>1 2026-11-29T10:00:38Z sensor suricata - - - BREAKWATER-DRILL {drill.token}"

    assert syslog.handle_message(message.encode(), "127.0.0.1", LOOPBACK) == 0

    drill.refresh_from_db()
    assert drill.status == Drill.Status.MISSED


def test_an_alert_inside_the_deadline_still_counts(drill):
    _age(drill, 23)
    services.confirm(drill, detected=True, source=Drill.Source.WEBHOOK)
    drill.refresh_from_db()
    assert drill.status == Drill.Status.DETECTED


def test_overdue_drills_expire_hourly_for_every_organization(drill):
    entry = next(
        e for e in settings.CELERY_BEAT_SCHEDULE.values() if e["task"] == "drills.expire_overdue"
    )
    assert entry["schedule"] == 60 * 60
    _age(drill, 25)

    assert expire_overdue() == 1

    drill.refresh_from_db()
    assert drill.status == Drill.Status.MISSED


def test_the_receiver_never_closes_connections_inside_a_transaction(drill, monkeypatch):
    # Inside a transaction, closing would break the caller's connection. PostgreSQL really
    # closes it; in-memory SQLite ignores the close, so only CI on PostgreSQL showed it.
    calls = []
    monkeypatch.setattr(syslog, "close_old_connections", lambda: calls.append("old"))
    monkeypatch.setattr(syslog.connections, "close_all", lambda: calls.append("all"))

    assert syslog.handle_message(f"BREAKWATER-DRILL {drill.token}".encode(), "127.0.0.1", LOOPBACK)

    assert calls == []
