"""Posture score, executive report, framework mapping and exports (iteration 11)."""

import csv
import io
from datetime import timedelta

import pytest
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from drills.models import Drill
from inventory.models import Asset
from posture.models import CheckResult
from remediation.models import Finding
from reports import frameworks, services, tasks
from reports.models import ScoreSnapshot
from scopes.models import Scope
from tests.test_inventory_import import verified_scope
from tests.test_validation import sign

pytestmark = pytest.mark.django_db


@pytest.fixture
def org(member):
    admin, org, _ = member()
    scope = verified_scope(org, "192.0.2.0/24")
    domain = verified_scope(org, "example.com", kind=Scope.Kind.DOMAIN)
    now = timezone.now()
    vpn = Asset.objects.create(
        organization=org,
        scope=scope,
        ip="192.0.2.10",
        port=443,
        fingerprint_id="ssl-vpn-gateway",
        first_seen=now,
        last_seen=now,
    )
    redis = Asset.objects.create(
        organization=org,
        scope=scope,
        ip="192.0.2.11",
        port=6379,
        fingerprint_id="redis",
        first_seen=now,
        last_seen=now,
    )
    Finding.objects.create(
        organization=org,
        asset=vpn,
        fingerprint_id="ssl-vpn-gateway",
        title='=HYPERLINK("x") VPN gateway',
        priority="immediate",
        priority_rank=4,
        first_seen=now,
        last_seen=now,
        cves=[{"id": "CVE-2024-21762"}],
    )
    Finding.objects.create(
        organization=org,
        asset=redis,
        fingerprint_id="redis",
        title="Redis",
        priority="urgent",
        priority_rank=3,
        status=Finding.Status.RESOLVED,
        first_seen=now - timedelta(days=10),
        last_seen=now,
        resolved_at=now,
        verified_fixed_at=now,
    )
    site = Asset.objects.create(
        organization=org,
        scope=domain,
        kind=Asset.Kind.DOMAIN,
        identifier="example.com",
        first_seen=now,
        last_seen=now,
    )
    CheckResult.objects.create(
        organization=org,
        asset=site,
        check_id="spf",
        status="fail",
        summary="No SPF",
        checked_at=now,
    )
    CheckResult.objects.create(
        organization=org,
        asset=site,
        check_id="tls",
        status="pass",
        summary="Modern TLS",
        checked_at=now,
    )
    Drill.objects.create(
        organization=org,
        asset=redis,
        fingerprint_id="redis",
        rule_ref="s",
        techniques=["T1190"],
        mode="event",
        status="detected",
        detected_at=timezone.now(),
    )
    sign(scope, admin)
    return admin, org


def test_score_combines_exposure_posture_and_detection(org):
    _, organization = org
    result = services.score(organization)
    assert result["parts"]["exposure"] == 75  # one Immediate finding open
    assert result["parts"]["posture"] == 50
    assert result["open_findings"]["immediate"] == 1
    expected = round((50 * 75 + 30 * 50 + 20 * result["parts"]["detection"]) / 100)
    assert result["score"] == expected


def test_score_without_posture_or_drills_uses_exposure_only(member):
    _, organization, _ = member()
    assert services.score(organization) == {
        "score": 100,
        "parts": {"exposure": 100, "posture": None, "detection": None},
        "open_findings": {"immediate": 0, "urgent": 0, "planned": 0, "monitor": 0},
    }


def test_snapshots_build_a_history_and_a_sparkline(org):
    _, organization = org
    today = timezone.localdate()
    services.record_snapshot(organization, day=today - timedelta(days=2))
    services.record_snapshot(organization)
    services.record_snapshot(organization)  # same day: updated, not duplicated
    assert ScoreSnapshot.objects.filter(organization=organization).count() == 2
    assert services.sparkline([0, 100]) == "0.0,64.0 320.0,0.0"
    assert services.sparkline([50]).count(",") == 2
    assert services.sparkline([]) == ""
    assert tasks.record_scores() >= 1


def test_framework_view_maps_evidence(org):
    _, organization = org
    view = services.framework_view(organization)
    rows = {row["code"]: row for f in view["functions"] for row in f["rows"]}
    assert rows["ID.RA-01"]["gaps"] == 1
    assert rows["PR.PS-02"]["gaps"] == 1  # the open finding has a CVE
    assert rows["PR.AA-05"]["gaps"] == 1  # remote access
    assert rows["RS.MI-02"]["met"] == 1  # verified fixed
    assert rows["PR.PS-01"]["gaps"] == 1  # SPF failed
    assert rows["PR.DS-02"]["met"] == 1  # TLS passed
    assert rows["GV.RR-02"]["met"] == 1  # signed rules of engagement
    names = [f["name"] for f in view["functions"]]
    assert names == ["Govern", "Identify", "Protect", "Detect", "Respond", "Recover"]
    cis = {c["number"]: c for c in view["cis"]}
    assert cis[7]["gaps"] == 1
    assert cis[9]["gaps"] == 1
    assert set(frameworks.CSF_SUBCATEGORIES) >= {
        code for codes, _ in frameworks.POSTURE_MAP.values() for code in codes
    }


def test_executive_report_page_and_exports(client, org, member):
    admin, organization = org
    client.force_login(admin)
    page = client.get(reverse("reports:executive", args=[organization.slug])).content.decode()
    assert "Posture score" in page
    assert "NIST Cybersecurity Framework 2.0" in page
    assert "Incidents are eradicated" in page
    assert "No automated evidence" in page  # Recover
    assert "<polyline" in page

    response = client.get(reverse("reports:findings_csv", args=[organization.slug]))
    rows = list(csv.DictReader(io.StringIO(response.content.decode())))
    assert response["Content-Disposition"].startswith("attachment")
    vpn = next(r for r in rows if r["service"] == "ssl-vpn-gateway")
    assert vpn["title"].startswith("'=")  # formula neutralised
    assert "PR.PS-02" in vpn["nist_csf"]
    checks = client.get(reverse("reports:checks_csv", args=[organization.slug])).content.decode()
    assert "spf" in checks
    data = client.get(reverse("reports:json", args=[organization.slug])).json()
    assert data["score"]["parts"]["exposure"] == 75
    assert {f["function"] for f in data["nist_csf"]} >= {"Govern", "Recover"}
    assert len(data["findings"]) == 2
    assert AuditEvent.objects.filter(action="report.exported").count() == 3

    outsider, _, _ = member()
    client.force_login(outsider)
    assert client.get(reverse("reports:json", args=[organization.slug])).status_code == 404


def test_empty_exports(client, member):
    user, organization, _ = member()
    client.force_login(user)
    response = client.get(reverse("reports:findings_csv", args=[organization.slug]))
    assert response.content == b""


def test_mapping_is_shown_for_each_finding_and_check(client, org):
    admin, organization = org
    client.force_login(admin)
    finding = Finding.objects.get(fingerprint_id="ssl-vpn-gateway")
    page = client.get(
        reverse("remediation:detail", args=[organization.slug, finding.pk])
    ).content.decode()
    assert "NIST CSF 2.0 ID.RA-01" in page
    assert "Vulnerabilities in assets are identified" in page
    assert "CIS Controls v8, control 7" in page
    assert "Continuous Vulnerability Management" in page
    posture_page = client.get(
        reverse("posture:overview", args=[organization.slug])
    ).content.decode()
    assert "CSF PR.DS-02" in posture_page  # the TLS check
    report = client.get(reverse("reports:executive", args=[organization.slug])).content.decode()
    assert "PR.PS-02" in report  # top finding with a CVE
    assert frameworks.for_check("unknown") == {"csf": [], "cis": [], "compliance": []}


def test_history_shows_each_part(client, org):
    admin, organization = org
    services.record_snapshot(organization, day=timezone.localdate() - timedelta(days=1))
    client.force_login(admin)
    report = client.get(reverse("reports:executive", args=[organization.slug])).content.decode()
    assert "How the score moved" in report
    data = client.get(reverse("reports:json", args=[organization.slug])).json()
    assert {"day", "score", "exposure", "posture", "detection", "open_findings"} <= set(
        data["history"][0]
    )
