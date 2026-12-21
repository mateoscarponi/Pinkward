"""Alerts when CISA adds a flaw of something an organization runs, and the one look after them."""

# ruff: noqa: F811  (fixtures from test_validation)
from datetime import date, timedelta

import pytest
import requests
from django.core import mail
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from inventory.importers import Row
from inventory.models import ImportBatch
from inventory.services import run_import
from remediation import kev_alerts
from remediation.models import Finding, KevAlert
from remediation.services import reprioritize
from tests.test_validation import (  # noqa: F401
    FakeSocket,
    http,
    network,
    org_setup,
    sign,
)
from validation.models import TestRun
from vulns import sync, tasks
from vulns.models import CveContext, KevEntry, SyncRun

pytestmark = pytest.mark.django_db
NEW = "CVE-2026-99001"


def forti(version):
    return Row(
        ip="192.0.2.10",
        port=443,
        vendor="Fortinet",
        product="FortiOS",
        version=version,
        protocol="ssl-vpn",
    )


@pytest.fixture
def listed(org_setup):
    """A FortiOS service in the inventory, and a way to have CISA list a flaw of it."""
    admin, org, scope, _ = org_setup
    admin.email = "admin@example.com"
    admin.save()

    def list_it(version="7.2.5", ransomware="Unknown"):
        run_import(org, [forti(version)], source=ImportBatch.Source.ACTIVE)
        KevEntry.objects.create(
            cve_id=NEW,
            vendor_project="Fortinet",
            product="FortiOS",
            vulnerability_name="Fortinet FortiOS Out-of-Bounds Write",
            required_action="Apply mitigations per vendor instructions.",
            known_ransomware_use=ransomware,
            date_added=date(2026, 12, 19),
        )
        CveContext.objects.create(
            cve_id=NEW,
            exploitation="active",
            affected={"fortios": [{"from": "7.2.0", "before": "7.2.7"}]},
            fetched_at=timezone.now(),
        )
        sync.link_products()
        reprioritize()
        return Finding.objects.get(organization=org, fingerprint_id="ssl-vpn-gateway")

    return admin, org, scope, list_it


def test_an_affected_service_raises_one_alert_and_one_email(listed, client, settings):
    settings.PLATFORM_URL = "https://pinkward.example"
    admin, org, _, list_it = listed
    finding = list_it()
    assert kev_alerts.raise_alerts([NEW]) == 1
    assert kev_alerts.raise_alerts([NEW]) == 0  # once per flaw, whatever happens next
    alert = KevAlert.objects.get()
    assert alert.finding == finding
    assert alert.certain

    [message] = mail.outbox
    assert message.to == [admin.email]
    assert NEW in message.body
    assert "1 affected, 0 that may be" in message.body
    assert "192.0.2.10" not in message.body  # e-mail is no place for addresses
    assert AuditEvent.objects.get(action="finding.kev_alert").details["emailed"] == 1

    client.force_login(admin)
    home = reverse("orgs:dashboard", args=[org.slug])
    page = client.get(home).content.decode()
    assert "Attackers are using a flaw that may affect you" in page
    assert "Your version is affected." in page
    client.post(reverse("remediation:alerts_seen", args=[org.slug]))
    assert "Attackers are using" not in client.get(home).content.decode()
    alert.refresh_from_db()
    assert alert.seen_by == admin
    finding.refresh_from_db()
    assert finding.status in Finding.ACTIVE_STATUSES


def test_a_fixed_version_is_not_alarmed_and_an_unknown_one_says_so(listed):
    _, org, _, list_it = listed
    finding = list_it("7.2.9")
    assert kev_alerts.raise_alerts([NEW]) == 0
    finding.asset.version = ""
    finding.asset.save()
    reprioritize()
    assert kev_alerts.raise_alerts([NEW]) == 1
    [alert] = kev_alerts.current(org)
    assert not alert.certain
    assert "0 affected, 1 that may be" in mail.outbox[0].body


def test_nothing_new_and_other_products_raise_nothing(listed):
    listed[3]()
    assert kev_alerts.raise_alerts([]) == 0
    assert kev_alerts.raise_alerts(["CVE-2026-99002"]) == 0
    assert mail.outbox == []


def test_a_flaw_that_ransomware_starts_using_alerts_again(listed):
    listed[3](ransomware="Known")
    kev_alerts.raise_alerts([NEW])
    assert kev_alerts.raise_alerts([], [NEW]) == 1
    assert "Ransomware groups are now known to use it." in mail.outbox[1].body


def test_emails_can_be_turned_off_and_training_gets_none(listed, settings):
    _, org, _, list_it = listed
    list_it()
    org.is_training = True
    org.save()
    kev_alerts.raise_alerts([NEW])
    assert mail.outbox == []
    assert kev_alerts.recheck_due() == 0
    assert "Training data" in KevAlert.objects.get().recheck_note
    KevAlert.objects.all().delete()
    org.is_training = False
    org.save()
    settings.KEV_ALERT_EMAILS = False
    assert kev_alerts.raise_alerts([NEW]) == 1
    assert mail.outbox == []


def test_the_service_is_looked_at_once_and_never_closed(listed, network):
    admin, _, scope, list_it = listed
    finding = list_it()
    kev_alerts.raise_alerts([NEW])
    services, connections = network
    services[("192.0.2.10", 443)] = lambda: FakeSocket(http(200, b"<title>hi</title>"))
    services[("192.0.2.10", 80)] = lambda: FakeSocket(http(200))
    sign(scope, admin, max_probes_per_minute=600)
    assert kev_alerts.recheck_due(sleep=lambda _: None) == 1
    assert {port for _, port in connections} == {443}  # that service and nothing else
    assert TestRun.objects.get().kind == TestRun.Kind.RECHECK
    alert = KevAlert.objects.get()
    assert alert.recheck_note.startswith("Checked again")
    assert kev_alerts.recheck_due(sleep=lambda _: None) == 0

    # Silence says nothing either: the finding stays as it was.
    services.clear()
    KevAlert.objects.update(recheck_run=None, recheck_note="")
    kev_alerts.recheck_due(sleep=lambda _: None)
    finding.refresh_from_db()
    assert finding.status in Finding.ACTIVE_STATUSES


def test_no_look_without_signed_rules_or_outside_the_window(listed, network):
    admin, _, scope, list_it = listed
    list_it()
    kev_alerts.raise_alerts([NEW])
    now = timezone.now()
    sign(
        scope,
        admin,
        window_start=(now + timedelta(hours=2)).time(),
        window_end=(now + timedelta(hours=3)).time(),
    )
    assert kev_alerts.recheck_due() == 0
    assert KevAlert.objects.get().recheck_note == ""  # waits for the window
    scope.testing_policy.delete()
    assert kev_alerts.recheck_due() == 0
    assert "not signed" in KevAlert.objects.get().recheck_note
    assert network[1] == []


# --- Asking CISA whether anything changed ---------------------------------------------------------


def _feed(*cves, ransomware="Unknown"):
    return {
        "vulnerabilities": [
            {"cveID": c, "dateAdded": "2026-12-19", "knownRansomwareCampaignUse": ransomware}
            for c in cves
        ]
    }


def test_the_catalogue_is_downloaded_only_when_it_changed():
    assert not sync.kev_unchanged(ask=lambda url: "a")  # nothing downloaded yet
    run = sync.sync_kev(fetch=lambda url: _feed(NEW), ask=lambda url: "a")
    assert run.etag == "a"
    SyncRun.objects.update(started_at=timezone.now() - timedelta(days=2))
    assert sync.kev_unchanged(ask=lambda url: "a")
    assert SyncRun.objects.get().started_at > timezone.now() - timedelta(minutes=1)
    assert not sync.kev_unchanged(ask=lambda url: "b")

    def offline(url):
        raise requests.ConnectionError

    assert not sync.kev_unchanged(ask=offline)


def test_a_change_of_ransomware_use_is_noticed():
    sync.sync_kev(fetch=lambda url: _feed(NEW))
    run = sync.sync_kev(fetch=lambda url: _feed(NEW, ransomware="Known"))
    assert (run.new_cves, run.now_ransomware) == ([], [NEW])
    run = sync.sync_kev(fetch=lambda url: _feed(NEW, ransomware="Known"))
    assert run.now_ransomware == []


def test_the_watch_syncs_only_on_a_change(monkeypatch):
    monkeypatch.setattr(tasks, "kev_unchanged", lambda: True)
    assert tasks.watch_kev() == {"changed": False, "rechecked": 0}
    monkeypatch.setattr(tasks, "kev_unchanged", lambda: False)
    monkeypatch.setattr(tasks, "sync_vulnerability_context", lambda: {"alerts": 2})
    assert tasks.watch_kev() == {"changed": True, "alerts": 2}
