"""Public statistics are a frozen monthly snapshot, as the threat model promises (A6).

Live figures would let anyone compare two requests and see the moment one organization opened or
fixed something, however large the cells are. They would also recompute every finding on each
anonymous request.
"""

from datetime import timedelta

import pytest
from django.urls import reverse
from django.utils import timezone

from metrics.compute import public_statistics
from metrics.models import PublicSnapshot
from remediation.models import Finding
from tests.test_metrics import utility

pytestmark = pytest.mark.django_db


def _three_utilities(make_org):
    for name in ("Water One", "Water Two", "Water Three"):
        utility(make_org, name)


def _month_start():
    return timezone.now().replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def test_published_figures_stay_frozen_for_the_month(client, make_org):
    _three_utilities(make_org)
    first = client.get(reverse("public_stats_json")).json()
    assert first["rows"][0]["open"] == 18
    assert first["rows"][0]["resolved"] == 18

    # Everything gets fixed today: what was published does not move until next month.
    Finding.objects.update(status=Finding.Status.RESOLVED, resolved_at=timezone.now())
    assert client.get(reverse("public_stats_json")).json() == first
    assert PublicSnapshot.objects.count() == 1


def test_figures_describe_findings_as_they_stood_when_the_month_began(make_org):
    _three_utilities(make_org)
    month_start = _month_start()
    open_findings = Finding.objects.filter(status__in=Finding.ACTIVE_STATUSES)
    fixed_this_month, seen_this_month = open_findings[0], open_findings[1]
    fixed_this_month.status = Finding.Status.RESOLVED
    fixed_this_month.resolved_at = month_start + timedelta(hours=1)
    fixed_this_month.save()
    Finding.objects.filter(pk=seen_this_month.pk).update(
        first_seen=month_start + timedelta(hours=2)
    )

    row = public_statistics(as_of=month_start)["rows"][0]

    assert row["open"] == 17  # still open when the month began; the new one is not counted
    assert row["resolved"] == 18


def test_the_page_names_the_month_and_the_publication_date(client, make_org):
    _three_utilities(make_org)
    period = (_month_start() - timedelta(days=1)).strftime("%Y-%m")

    page = client.get(reverse("public_stats")).content.decode()

    assert f"at the end of {period}" in page
    assert "stay frozen until next month" in page
    assert PublicSnapshot.objects.get().period == period
