from datetime import UTC, datetime

import pytest
from django.urls import reverse

from inventory.importers import Row
from inventory.services import run_import
from metrics.compute import organization_summary, public_statistics
from orgs.models import Organization
from tests.test_inventory_import import verified_scope

pytestmark = pytest.mark.django_db
T1 = datetime(2026, 10, 1, 6, 0, tzinfo=UTC)
T2 = datetime(2026, 10, 11, 6, 0, tzinfo=UTC)


def utility(make_org, name, *, contribute=True, country="AR", hosts=12):
    org = make_org(
        name=name,
        sector=Organization.Sector.WATER,
        country=country,
        contribute_to_public_statistics=contribute,
    )
    verified_scope(org, "192.0.2.0/24")
    rows = [
        Row(ip=f"192.0.2.{n}", port=502, protocol="modbus", observed_at=T1)
        for n in range(1, hosts + 1)
    ]
    run_import(org, rows, source="shadowserver", complete_snapshot=True)
    # Ten days later, half of the services are gone.
    keep = [
        Row(ip=f"192.0.2.{n}", port=502, protocol="modbus", observed_at=T2)
        for n in range(1, hosts // 2 + 1)
    ]
    run_import(org, keep, source="shadowserver", complete_snapshot=True)
    return org


def test_organization_summary(make_org):
    org = utility(make_org, "Lakeside Water")
    summary = organization_summary(org)
    assert summary["open"] == 6
    assert summary["resolved"] == 6
    assert summary["median_days_to_remediate"] == 10.0
    assert summary["remediated_within_30_days"] == 0.5


def test_public_statistics_require_opt_in_and_minimum_groups(make_org):
    utility(make_org, "Water One")
    utility(make_org, "Water Two")
    stats = public_statistics()
    assert stats["rows"] == []  # only two organizations: below the minimum of three
    assert stats["suppressed_cells"] == 1
    assert stats["contributing_organizations"] is None

    utility(make_org, "Water Three")
    utility(make_org, "Not Sharing", contribute=False)
    stats = public_statistics()
    assert len(stats["rows"]) == 1
    row = stats["rows"][0]
    assert (row["country"], row["sector"], row["category"]) == (
        "AR",
        "water",
        "industrial-and-building",
    )
    assert row["open"] == 18  # the non-contributing utility is excluded
    assert row["median_days_to_remediate"] == 10.0
    assert stats["contributing_organizations"] == 3


def test_small_cells_are_suppressed(make_org, settings):
    settings.PUBLIC_STATS_MIN_ORGANIZATIONS = 1
    utility(make_org, "Tiny Utility", hosts=4)  # 4 findings < 10
    assert public_statistics()["rows"] == []


def test_public_pages_never_show_addresses_or_names(client, make_org):
    for name in ("Water One", "Water Two", "Water Three"):
        utility(make_org, name)
    page = client.get(reverse("public_stats")).content.decode()
    data = client.get(reverse("public_stats_json")).json()
    assert "192.0.2." not in page
    assert "Water One" not in page
    assert "192.0.2." not in str(data)
    assert data["rows"][0]["open"] == 18


def test_admin_controls_public_contribution(client, member):
    user, org, _ = member()
    client.force_login(user)
    client.post(reverse("metrics:toggle_public", args=[org.slug]), {"contribute": "on"})
    org.refresh_from_db()
    assert org.contribute_to_public_statistics
    client.post(reverse("metrics:toggle_public", args=[org.slug]), {})
    org.refresh_from_db()
    assert not org.contribute_to_public_statistics
    assert client.get(reverse("metrics:organization", args=[org.slug])).status_code == 200
