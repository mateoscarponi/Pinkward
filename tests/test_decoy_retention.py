"""The daily decoy purge never reads a zero or negative retention as "delete everything"."""

from datetime import timedelta

import pytest
from django.utils import timezone

from intel.models import DecoyEvent
from intel.services import import_decoy_events, purge_old_events
from tests.test_intel import LOG

pytestmark = pytest.mark.django_db


@pytest.mark.parametrize("days", [0, -1])
def test_zero_or_negative_retention_keeps_every_event(member, settings, days):
    user, org, _ = member()
    import_decoy_events(org, LOG, user=user)
    DecoyEvent.objects.update(occurred_at=timezone.now() - timedelta(days=4000))
    kept = DecoyEvent.objects.count()
    assert kept > 0

    settings.DECOY_EVENT_RETENTION_DAYS = days

    assert purge_old_events() == 0
    assert DecoyEvent.objects.count() == kept
