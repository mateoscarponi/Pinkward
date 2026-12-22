"""Surface monitoring: photos, the comparison between two of them, and the findings it opens."""

from datetime import timedelta
from pathlib import Path

import pytest
import yaml
from django.conf import settings
from django.core.management import call_command
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from inventory import discovery
from inventory.models import Asset, DiscoveryRun
from knowledge import changes as catalog
from knowledge.schema import SchemaError
from monitoring import compare, services, tasks
from monitoring.models import MonitoringRun, SurfaceSnapshot
from networks.sources import Sources
from orgs.models import Membership, Organization
from posture import checks
from posture import services as posture
from remediation.models import Finding
from reports import frameworks
from scopes.models import Scope
from tests.test_inventory_import import verified_scope

pytestmark = pytest.mark.django_db
SEED = "example.com"
# Answers for the steps a test does not look at: nothing leaves the computer.
OFFLINE = {
    "lookalike_sources": {"ct": lambda query: [], "lookup": lambda name, rdtype: []},
    "network_sources": Sources(
        registry=lambda ip: {},
        routing=lambda ip: {},
        as_name=lambda asn: "",
        announced=lambda asn: [],
        dns=lambda name, rdtype: [],
    ),
}
BASE = {
    "www.example.com": {"a": ["192.0.2.80"]},
    "vpn.example.com": {"a": ["192.0.2.10"]},
}


# --- Helpers -----------------------------------------------------------------------------------


@pytest.fixture
def org(member):
    user, org, _ = member(role=Membership.Role.ANALYST)
    org.user = user
    org.domain = verified_scope(org, SEED, kind=Scope.Kind.DOMAIN)
    verified_scope(org, "192.0.2.0/24")
    return org


def found(
    names=None, *, mx=("mx.example.com",), ns=("ns1.example.com",), ct_ok=True, unresolved=()
):
    """What discovery would have found for example.com."""
    result = discovery.Found()
    result.ct_ok = ct_ok
    result.add_hostname(SEED, "seed")
    result.records[SEED] = {"MX": list(mx), "NS": list(ns), "TXT": []}
    for host in mx:
        result.add_hostname(host, "dns_mx")
    for host in ns:
        result.add_hostname(host, "dns_ns")
    for name, spec in (names if names is not None else BASE).items():
        result.add_hostname(name, spec.get("source", "ct"))
        if name in unresolved:
            continue
        entry = result.records.setdefault(name, {})
        if spec.get("cname"):
            entry["CNAME"] = list(spec["cname"])
        if spec.get("a"):
            entry["A"] = list(spec["a"])
            for ip in spec["a"]:
                result.addresses.setdefault(ip, set()).add(name)
    return result


def discover(org, result, *, when=None):
    """A discovery photo, through the same code as a real run."""
    when = when or timezone.now()
    run = DiscoveryRun.objects.create(organization=org, scope=org.domain)
    discovery.store(org, run, result)
    return services.record_discovery(run, result, taken_at=when)


def named(org, identifier, kind=Asset.Kind.HOSTNAME, **details):
    now = timezone.now()
    asset, _ = Asset.objects.get_or_create(
        organization=org,
        kind=kind,
        identifier=identifier,
        defaults={"scope": org.domain, "first_seen": now, "last_seen": now, "details": details},
    )
    return asset


def check(org, when, results):
    """A posture photo. ``results``: (identifier, check id) -> (status, summary, fix, evidence)."""
    pending = []
    for (identifier, check_id), (status, summary, fix, evidence) in results.items():
        kind = Asset.Kind.DOMAIN if identifier == SEED else Asset.Kind.HOSTNAME
        asset = named(org, identifier, kind=kind, a=["192.0.2.10"])
        pending.append(
            (asset, checks.Result(checks.CHECKS[check_id], status, summary, fix, evidence))
        )
    posture.store_results(org, pending, now=when)
    return services.latest(org)


def tls(days, now, **extra):
    evidence = {
        "not_after": (now + timedelta(days=days)).isoformat(),
        "legacy_versions": [],
        "weak_ciphers": [],
        "forward_secrecy": True,
        **extra,
    }
    status = "pass" if days >= 30 else ("warn" if days >= 14 else "fail")
    return (status, "Certificate.", "Renew it." if status != "pass" else "", evidence)


def kinds(changes):
    return [(c.kind, c.subject) for c in changes]


def change_findings(org):
    return Finding.objects.filter(organization=org, fingerprint_id__startswith="change:")


# --- The catalog of change types -----------------------------------------------------------------


def test_the_change_types_match_the_code_and_the_frameworks():
    types = catalog.load_changes()
    assert tuple(types) == catalog.TYPES
    regressions = types["check-regressed"].checks
    failing = {
        "spf",
        "spf_lookups",
        "dmarc",
        "dmarc_reports",
        "tls_reports",
        "domain_expiry",
        "domain_lock",
        "name_servers",
        "mta_sts",
        "dnssec",
        "tls",
        "headers",
        "security_txt",
        "dangling_cname",
    }
    assert set(regressions) == failing
    assert set(regressions) <= set(checks.CHECKS)
    research = Path(settings.BASE_DIR, "docs", "research.md").read_text(encoding="utf-8")
    for change_type in types.values():
        assert set(change_type.csf) <= set(frameworks.CSF_SUBCATEGORIES)
        assert set(change_type.cis) <= set(frameworks.CIS_CONTROLS)
        variants = [change_type] + [change_type.for_check(c) for c in change_type.checks]
        for variant in variants:
            for reference in variant.exploitation_evidence:
                assert f"| {reference} |" in research, reference


def _catalog_data():
    return yaml.safe_load(catalog.CHANGES_FILE.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda d: d["changes"].pop("new-host"), "must define exactly"),
        (lambda d: d.update(version=2), "unsupported"),
        (lambda d: d["changes"]["new-host"].update(colour="red"), "unknown keys"),
        (
            lambda d: d["changes"]["new-host"]["remediation"][0].update(title="Fix {secret}"),
            "placeholders",
        ),
        (
            lambda d: d["changes"]["new-host"].update(
                exploitation={"level": "active", "evidence": []}
            ),
            "must cite evidence",
        ),
        (lambda d: d["changes"]["new-host"]["attack"].update(techniques=["T12"]), "technique"),
        (lambda d: d["changes"]["new-host"]["frameworks"].update(cis=[19]), "CIS"),
        (lambda d: d["changes"]["new-host"].update(checks={"spf": {}}), "only check-regressed"),
        (lambda d: d["changes"]["check-regressed"]["checks"]["spf"].pop("human_impact"), "missing"),
        (lambda d: d["changes"]["new-host"]["references"][0].update(url="http://x"), "https"),
    ],
)
def test_the_change_types_are_validated_strictly(mutate, message):
    data = _catalog_data()
    mutate(data)
    with pytest.raises(SchemaError, match=message):
        catalog.parse_changes(data)


def test_change_keys_resolve_and_fill_only_known_placeholders():
    dmarc = catalog.resolve("change:check-regressed:dmarc")
    assert (dmarc.name, dmarc.key, dmarc.exploitation, dmarc.techniques) == (
        "DMARC got worse",
        "change:check-regressed:dmarc",
        "public",
        ("T1566",),
    )
    assert catalog.resolve("change:check-regressed:dkim") is None  # informational only
    assert catalog.resolve("change:unknown") is None
    assert (
        catalog.fill("{name} {__class__} {before}", {"name": "a.example.com"}) == "a.example.com  "
    )


# --- Comparing photos ----------------------------------------------------------------------------


def test_the_first_photo_is_a_baseline(org):
    photo = discover(org, found())
    assert photo.changes == 0
    assert photo.hostnames == 5  # the domain, www, vpn, the mail server and the name server
    assert not change_findings(org).exists()
    assert services.changes_since(org)["since"] is None


def test_a_new_host_in_a_verified_scope_opens_a_finding_with_the_model_priority(org):
    discover(org, found(), when=timezone.now() - timedelta(days=8))
    photo = discover(org, found({**BASE, "files.example.com": {"a": ["192.0.2.44"]}}))
    changes = compare.compare(services.reference(org)[0].data, photo.data)
    assert ("host_added", "files.example.com") in kinds(changes)
    added = next(c for c in changes if c.kind == "host_added")
    assert added.important
    assert added.in_scope
    assert added.label == "New host"
    assert "certificate logs" in added.text
    assert "192.0.2.44" in added.text

    finding = change_findings(org).get()
    assert finding.fingerprint_id == "change:new-host"
    assert finding.asset.identifier == "files.example.com"
    assert finding.title == "New host name"
    # ADR 0003 with the inputs of knowledge/changes.yaml: none + open + no + low = 1, Monitor.
    assert (finding.priority, finding.score) == ("monitor", 1)
    assert finding.decision["inputs"]["exposure"] == "open"
    steps = list(finding.steps.values_list("detail", flat=True))
    assert len(steps) == 3
    assert "files.example.com" in steps[0]
    assert finding.change["kind"] == "host_added"


def test_a_new_host_outside_the_verified_scopes_stays_a_candidate(org):
    discover(org, found())
    outside = {
        **BASE,
        "status.example.com": {"cname": ["status.provider.example.net"]},
        "status.provider.example.net": {"source": "dns_cname", "a": ["203.0.113.40"]},
    }
    photo = discover(org, found(outside))
    changes = {
        c.subject: c for c in compare.compare(SurfaceSnapshot.objects.last().data, photo.data)
    }
    candidate = changes["status.provider.example.net"]
    assert candidate.kind == "host_added"
    assert not candidate.in_scope
    assert not candidate.important
    assert candidate.label == "Candidate"
    assert "outside your verified scopes" in candidate.text
    assert "verify example.net" in candidate.first_fix
    asset = Asset.objects.get(organization=org, identifier="status.provider.example.net")
    assert asset.status == Asset.Status.CANDIDATE
    # Only the in-scope alias opened a finding; the provider's name never does.
    assert list(change_findings(org).values_list("asset__identifier", flat=True)) == [
        "status.example.com"
    ]


def test_a_host_counts_as_gone_after_two_misses_and_its_finding_closes(org):
    discover(org, found(), when=timezone.now() - timedelta(days=21))
    discover(
        org,
        found({**BASE, "old.example.com": {"a": ["192.0.2.9"]}}),
        when=timezone.now() - timedelta(days=14),
    )
    assert change_findings(org).get().status == Finding.Status.OPEN
    once = discover(org, found(), when=timezone.now() - timedelta(days=7))
    assert "old.example.com" in once.data["domains"][SEED]["names"]  # one miss: still there
    twice = discover(org, found())
    assert "old.example.com" not in twice.data["domains"][SEED]["names"]
    changes = compare.compare(once.data, twice.data)
    assert ("host_removed", "old.example.com") in kinds(changes)
    finding = change_findings(org).get()
    assert finding.status == Finding.Status.RESOLVED
    assert finding.resolution == "No longer found by discovery."


def test_a_certificate_log_outage_never_reports_names_as_gone(org):
    first = discover(org, found())
    for _ in range(3):
        photo = discover(org, found({}, ct_ok=False))  # only DNS answered
        assert set(photo.data["domains"][SEED]["names"]) == set(
            first.data["domains"][SEED]["names"]
        )
    assert not [c for c in compare.compare(first.data, photo.data) if c.kind == "host_removed"]


def test_dns_changes_are_reported_without_a_finding(org):
    old = discover(org, found())
    moved = {
        **BASE,
        "www.example.com": {"a": ["203.0.113.9"]},
        "vpn.example.com": {"cname": ["vpn.provider.example.net"], "a": ["192.0.2.10"]},
    }
    new = discover(org, found(moved))
    changes = {c.subject: c for c in compare.compare(old.data, new.data)}
    www = changes["www.example.com"]
    assert www.kind == "dns_changed"
    assert not www.important
    assert www.outside == ["203.0.113.9"]
    assert www.text == (
        "Now points to 203.0.113.9 (was 192.0.2.80). 203.0.113.9 is outside your verified scopes."
    )
    assert "verify the new address block" in www.first_fix
    # An alias is compared by its target, never by the provider's rotating addresses.
    assert changes["vpn.example.com"].after == ["vpn.provider.example.net"]
    assert not change_findings(org).exists()
    # A name not resolved this time (the run hit its limit) keeps what was known: no change.
    again = discover(org, found(moved, unresolved=("www.example.com",)))
    assert not compare.compare(new.data, again.data)


def test_new_name_and_mail_servers_open_urgent_findings_the_owner_confirms(org):
    discover(org, found())
    discover(org, found(ns=("ns1.attacker.example.net",), mx=("mx.attacker.example.net",)))
    by_key = {f.fingerprint_id: f for f in change_findings(org)}
    ns = by_key["change:name-servers-changed"]
    mx = by_key["change:mail-servers-changed"]
    for finding in (ns, mx):
        # public (R11.9) + open + not automatable + high impact = 4: Urgent.
        assert (finding.priority, finding.score) == ("urgent", 4)
        assert finding.asset.kind == Asset.Kind.DOMAIN
    assert "ns1.example.com" in ns.change["text"]
    assert "ns1.attacker.example.net" in ns.change["text"]
    assert "from ns1.example.com to ns1.attacker.example.net" in ns.steps.first().detail
    # An empty answer is not a change until a second run confirms it.
    before = services.latest(org)
    photo = discover(org, found(ns=(), mx=()))
    assert photo.data["domains"][SEED]["ns"] == ["ns1.attacker.example.net"]
    zone_kinds = {"name_servers_changed", "mail_servers_changed", "mail_servers_removed"}
    assert not [c for c in compare.compare(before.data, photo.data) if c.kind in zone_kinds]
    # The owner confirms the change; the next photo closes the finding.
    Finding.objects.filter(pk=ns.pk).update(status=Finding.Status.MITIGATED)
    discover(org, found(ns=("ns1.attacker.example.net",), mx=("mx.attacker.example.net",)))
    ns.refresh_from_db()
    assert ns.status == Finding.Status.RESOLVED
    assert ns.resolution.startswith("Confirmed by the owner")
    # A domain that starts receiving mail is reported, but opens no finding.
    old = {
        "version": 1,
        "domains": {SEED: {"scope": org.domain.pk, "names": {}, "mx": [], "ns": []}},
    }
    new = {
        "version": 1,
        "domains": {
            SEED: {"scope": org.domain.pk, "names": {}, "mx": ["mx.example.com"], "ns": []}
        },
    }
    [first_mail] = compare.compare(old, new)
    assert first_mail.kind == "mail_servers_changed"
    assert not first_mail.important


def test_an_expiring_certificate_opens_a_finding_and_its_renewal_proves_the_fix(org):
    now = timezone.now()
    check(
        org, now - timedelta(days=7), {("vpn.example.com", "tls"): tls(60, now - timedelta(days=7))}
    )
    photo = check(org, now, {("vpn.example.com", "tls"): tls(12, now)})
    changes = compare.compare(services.reference(org)[0].data, photo.data, now=now)
    # The TLS check failed only because of the date: reported as a certificate, not as TLS.
    assert kinds(changes) == [("certificate_expiring", "vpn.example.com")]
    expiring = changes[0]
    assert expiring.days == 12
    assert expiring.tone == "fail"
    assert "expires on" in expiring.text
    finding = change_findings(org).get()
    assert finding.fingerprint_id == "change:certificate-expiring"
    assert finding.priority == "planned"  # none + open + no + medium = 2
    assert finding.steps.first().title.startswith("Renew the certificate before ")

    renewed = check(org, now + timedelta(hours=1), {("vpn.example.com", "tls"): tls(90, now)})
    assert ("certificate_renewed", "vpn.example.com") in kinds(
        compare.compare(photo.data, renewed.data)
    )
    finding.refresh_from_db()
    assert finding.status == Finding.Status.RESOLVED
    assert finding.verified_fixed_at is not None
    assert finding.verification["source"] == "monitoring"


def test_a_check_that_got_worse_opens_a_finding_and_closes_when_it_passes(org, client):
    now = timezone.now()
    reject = ("pass", "DMARC asks receivers to reject forged mail.", "", {})
    monitoring = (
        "warn",
        "DMARC is in monitoring mode (p=none): forged mail still arrives.",
        "Move to p=reject.",
        {},
    )
    check(org, now - timedelta(days=2), {(SEED, "dmarc"): reject})
    check(
        org,
        now - timedelta(days=1),
        {(SEED, "dmarc"): ("error", "Lookup failed.", "Try again.", {})},
    )
    photo = check(org, now, {(SEED, "dmarc"): monitoring})
    # pass, then "could not check", then needs attention: still a regression from pass.
    assert photo.data["posture"]["hosts"][SEED]["checks"]["dmarc"]["settled"] == "warn"
    finding = change_findings(org).get()
    assert finding.fingerprint_id == "change:check-regressed:dmarc"
    assert finding.title == "DMARC got worse"
    assert finding.priority == "planned"  # public + open + automatable + low = 3
    assert finding.steps.first().detail == "Move to p=reject."
    assert frameworks.for_finding(finding)["csf"][0]["code"] == "PR.PS-01"

    client.force_login(org.user)
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk])).content.decode()
    assert "What changed" in page
    assert "DMARC got worse: DMARC is in monitoring mode" in page
    assert "attack.mitre.org/techniques/T1566/" in page

    fixed = check(org, now + timedelta(hours=1), {(SEED, "dmarc"): reject})
    assert ("check_fixed", SEED) in kinds(compare.compare(photo.data, fixed.data))
    finding.refresh_from_db()
    assert finding.status == Finding.Status.RESOLVED
    assert finding.resolution == "The check passes again."
    assert finding.verified_fixed_at is not None
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk])).content.decode()
    assert "Verified fixed by the posture checks</span> on " in page
    # It got worse again: the same finding reopens.
    check(org, now + timedelta(hours=2), {(SEED, "dmarc"): monitoring})
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN
    assert finding.reopened_count == 1


def test_a_check_reported_fixed_that_still_fails_goes_back_to_open(org):
    now = timezone.now()
    check(org, now - timedelta(days=1), {(SEED, "spf"): ("pass", "SPF rejects.", "", {})})
    check(org, now, {(SEED, "spf"): ("fail", "No SPF record.", "Publish SPF.", {})})
    finding = change_findings(org).get()
    Finding.objects.filter(pk=finding.pk).update(status=Finding.Status.MITIGATED)
    check(
        org,
        now + timedelta(hours=1),
        {(SEED, "spf"): ("fail", "No SPF record.", "Publish SPF.", {})},
    )
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN
    assert "still fail" in finding.status_note


def test_a_dangling_alias_is_urgent(org):
    now = timezone.now()
    ok = ("pass", "The alias target exists.", "", {})
    gone = (
        "fail",
        "The name points to app.cloud.example.net, which no longer exists.",
        "Delete the CNAME record.",
        {},
    )
    check(org, now - timedelta(days=1), {("app.example.com", "dangling_cname"): ok})
    check(org, now, {("app.example.com", "dangling_cname"): gone})
    finding = change_findings(org).get()
    assert finding.title == "Alias now points nowhere (subdomain takeover)"
    assert finding.priority == "urgent"  # public + open + automatable + high = 5


def test_changes_of_a_lapsed_scope_are_hidden(org):
    discover(org, found(), when=timezone.now() - timedelta(days=8))
    discover(org, found({**BASE, "files.example.com": {"a": ["192.0.2.44"]}}))
    assert services.changes_since(org)["changes"]
    Scope.objects.filter(pk=org.domain.pk).update(verified_until=timezone.now())
    assert services.changes_since(org)["changes"] == []


# --- Pages, runs and the schedule ----------------------------------------------------------------


def test_the_dashboard_says_what_changed_since_last_week(client, org):
    client.force_login(org.user)
    url = reverse("orgs:dashboard", args=[org.slug])
    assert "No photo of your surface yet" in client.get(url).content.decode()
    week_ago = timezone.now() - timedelta(days=7, hours=1)
    discover(org, found(), when=week_ago)
    page = client.get(url).content.decode()
    assert "This is the first photo of your surface" in page
    discover(org, found({**BASE, "files.example.com": {"a": ["192.0.2.44"]}}))
    page = client.get(url).content.decode()
    assert f"What changed since {week_ago:%Y-%m-%d}" in page
    assert "files.example.com" in page
    assert "New host name, first seen in certificate logs." in page
    assert "First fix" in page
    assert "Confirm that you know this host" in page
    assert "Monitor</span> finding" in page
    assert reverse("monitoring:changes", args=[org.slug]) in page


def test_the_changes_page_compares_periods_and_lists_photos(client, org):
    discover(org, found(), when=timezone.now() - timedelta(days=40))
    discover(org, found(), when=timezone.now() - timedelta(days=10))
    discover(org, found({**BASE, "files.example.com": {"a": ["192.0.2.44"]}}))
    client.force_login(org.user)
    url = reverse("monitoring:changes", args=[org.slug])
    page = client.get(url, {"days": "30"}).content.decode()
    assert "What changed since" in page
    assert 'aria-current="page">30 days' in page
    assert "files.example.com" in page
    assert "Discovery" in page
    assert client.get(url, {"days": "nonsense"}).status_code == 200
    assert 'href="' + url + '" aria-current="page"' in client.get(url).content.decode()


def test_run_now_needs_an_analyst_and_a_verified_domain(client, member, org, monkeypatch):
    ran = []
    monkeypatch.setattr(services, "run", lambda run, **kw: ran.append(run.pk) or run)
    url = reverse("monitoring:run", args=[org.slug])
    viewer, _, _ = member(role=Membership.Role.VIEWER, org=org)
    client.force_login(viewer)
    assert client.post(url).status_code == 403
    outsider, _, _ = member()
    client.force_login(outsider)
    assert client.post(url).status_code == 404
    assert client.get(reverse("monitoring:changes", args=[org.slug])).status_code == 404

    client.force_login(org.user)
    assert client.post(url).status_code == 302
    run = MonitoringRun.objects.get()
    assert (run.trigger, run.started_by, ran) == ("manual", org.user, [run.pk])
    assert AuditEvent.objects.filter(action="monitoring.started", organization=org).exists()
    response = client.post(url, follow=True)  # the first run never finished: still running
    assert "already running" in response.content.decode()

    _, empty, _ = member(role=Membership.Role.ANALYST, user=org.user)
    response = client.post(reverse("monitoring:run", args=[empty.slug]), follow=True)
    assert "Verify a domain first" in response.content.decode()


def test_a_monitoring_run_looks_up_the_networks_too(org, monkeypatch):
    from networks import services as networks
    from networks.models import NetworkSearch
    from tests.test_discovery import SOURCES
    from tests.test_posture import GOOD_HEADERS, lookup_from, page
    from tests.test_posture import tls as probe

    posture_sources = {
        "lookup": lookup_from({}),
        "fetch": lambda h, p: page(**GOOD_HEADERS),
        "probe": probe(),
    }

    def monitor(trigger=MonitoringRun.Trigger.SCHEDULE):
        run = MonitoringRun.objects.create(organization=org, trigger=trigger)
        services.run(run, discovery_sources=SOURCES, posture_sources=posture_sources, **OFFLINE)
        run.refresh_from_db()
        return run

    assert not monitor().errors
    search = NetworkSearch.objects.get(organization=org)
    assert search.trigger == NetworkSearch.Trigger.SCHEDULE
    assert search.finished_at is not None
    NetworkSearch.objects.create(organization=org, trigger=NetworkSearch.Trigger.MANUAL)
    assert "A search for your networks was already running." in monitor().errors
    NetworkSearch.objects.update(finished_at=timezone.now())

    def broken(organization, **kwargs):
        raise RuntimeError("bug")

    monkeypatch.setattr(networks, "search_networks", broken)
    assert "The search for your networks failed." in monitor(MonitoringRun.Trigger.MANUAL).errors


def test_a_monitoring_run_discovers_each_domain_then_checks_posture(org):
    from tests.test_discovery import SOURCES
    from tests.test_posture import GOOD_HEADERS, lookup_from, page
    from tests.test_posture import tls as probe

    run = MonitoringRun.objects.create(organization=org, trigger=MonitoringRun.Trigger.MANUAL)
    posture_sources = {
        "lookup": lookup_from({}),
        "fetch": lambda h, p: page(**GOOD_HEADERS),
        "probe": probe(),
    }
    services.run(run, discovery_sources=SOURCES, posture_sources=posture_sources, **OFFLINE)
    run.refresh_from_db()
    assert run.finished_at is not None
    assert run.domains == 1
    assert not run.errors
    assert run.snapshot == services.latest(org)
    sources = list(
        SurfaceSnapshot.objects.order_by("taken_at", "pk").values_list("source", flat=True)
    )
    assert sources == ["discovery", "posture"]
    assert AuditEvent.objects.filter(action="monitoring.run", organization=org).exists()

    # A second pass compares with the photo taken before it started.
    again = MonitoringRun.objects.create(organization=org, trigger=MonitoringRun.Trigger.SCHEDULE)
    services.run(again, discovery_sources=SOURCES, posture_sources=posture_sources, **OFFLINE)
    again.refresh_from_db()
    assert again.baseline == run.snapshot
    assert again.changes == 0


def test_monitoring_runs_every_week_for_organizations_with_a_verified_domain(
    org, member, monkeypatch
):
    entry = next(
        e
        for e in settings.CELERY_BEAT_SCHEDULE.values()
        if e["task"] == "monitoring.run_scheduled_monitoring"
    )
    assert entry["schedule"] == 7 * 24 * 60 * 60
    assert not any(
        e["task"] == "inventory.refresh_attack_surface"
        for e in settings.CELERY_BEAT_SCHEDULE.values()
    )
    _, cidr_only, _ = member()
    verified_scope(cidr_only, "198.51.100.0/24")
    queued = []
    monkeypatch.setattr(tasks.monitor_organization, "delay", lambda *args: queued.append(args))
    assert tasks.run_scheduled_monitoring() == 1
    assert queued == [(org.pk, MonitoringRun.objects.get(organization=org).pk)]
    assert tasks.run_scheduled_monitoring() == 0  # one run per organization at a time
    assert tasks.monitor_organization.run(999_999) == "missing"


def test_photos_older_than_the_retention_period_are_purged_but_never_the_latest(org, settings):
    old = discover(org, found(), when=timezone.now() - timedelta(days=400))
    settings.SURFACE_SNAPSHOT_RETENTION_DAYS = 0
    discover(org, found())
    assert SurfaceSnapshot.objects.filter(pk=old.pk).exists()  # 0 keeps everything
    settings.SURFACE_SNAPSHOT_RETENTION_DAYS = 180
    discover(org, found())
    assert not SurfaceSnapshot.objects.filter(pk=old.pk).exists()
    # An organization whose only photo is old keeps it: it is still the latest.
    SurfaceSnapshot.objects.all().delete()
    only = discover(org, found(), when=timezone.now() - timedelta(days=300))
    assert services.purge(org) == 0
    assert SurfaceSnapshot.objects.filter(pk=only.pk).exists()


def test_change_findings_stay_out_of_public_statistics(org):
    from metrics.compute import public_statistics

    Organization.objects.filter(pk=org.pk).update(contribute_to_public_statistics=True)
    discover(org, found(), when=timezone.now() - timedelta(days=8))
    discover(org, found({**BASE, "files.example.com": {"a": ["192.0.2.44"]}}))
    assert change_findings(org).exists()
    stats = public_statistics()
    assert all(cell["category"] != "surface-change" for cell in stats.get("cells", []))
    assert "other" not in str(stats.get("cells", []))


def test_a_change_finding_can_be_notified_from_its_host_name(client, org, monkeypatch):
    from notices import contacts

    discover(org, found(), when=timezone.now() - timedelta(days=8))
    discover(org, found({**BASE, "files.example.com": {"a": ["192.0.2.44"]}}))
    finding = change_findings(org).get()
    seen = {}
    monkeypatch.setattr(contacts, "discover", lambda **kw: seen.update(kw) or [])
    client.force_login(org.user)
    response = client.get(reverse("notices:contacts", args=[org.slug, finding.pk]))
    assert response.status_code == 200
    assert seen == {"ip": "", "hostname": "files.example.com"}


def test_the_training_scenario_has_a_week_of_monitoring(make_user):
    make_user(username="trainer")
    call_command("load_training_data", username="trainer", history=True)
    org = Organization.objects.get(slug="saltmarsh-logistics-training")
    assert SurfaceSnapshot.objects.filter(organization=org).count() == 4
    summary = services.changes_since(org)
    found_kinds = {(c.kind, c.subject) for c in summary["changes"]}
    assert {
        ("host_added", "files.example.com"),
        ("host_added", "status.example.com"),
        ("host_added", "saltmarsh.statuspage.example.net"),
        ("dns_changed", "www.example.com"),
        ("check_regressed", "example.com"),
        ("check_fixed", "www.example.com"),
        ("certificate_expiring", "vpn.example.com"),
    } <= found_kinds
    services_findings = org.findings.filter(asset__kind=Asset.Kind.SERVICE)
    swept = {"192.0.2.3", "192.0.2.5"}  # what the check of the office network found (ADR 0011)
    swept.add("192.0.2.60")  # the closed service that has a receipt (ADR 0025)
    # The landing page's six exposed services are unchanged (the vendor access register's
    # findings sit on two of them, ADR 0018).
    exposed = services_findings.exclude(fingerprint_id__startswith="change:vendor-access-")
    assert exposed.exclude(asset__ip__in=swept).count() == 6
    assert set(services_findings.values_list("asset__ip", flat=True)) >= swept
    lookalikes = change_findings(org).filter(fingerprint_id__startswith="change:lookalike-domain:")
    mail = change_findings(org).filter(fingerprint_id__startswith="change:dmarc-")
    cloud = change_findings(org).filter(fingerprint_id__startswith="change:cloud-")
    assert cloud.count() == 7  # what the recorded AWS account exposes (ADR 0014)
    register = change_findings(org).filter(fingerprint_id__startswith="change:vendor-access-")
    assert register.count() == 2  # what the vendor access register shows (ADR 0018)
    pages = change_findings(org).filter(fingerprint_id__startswith="change:page-")
    assert pages.count() == 2  # what the recorded web pages show (ADR 0024)
    touched = change_findings(org).filter(fingerprint_id__startswith="change:tripwire-touched:")
    assert touched.count() == 1  # the fake key somebody used (ADR 0031)
    titles = set(
        change_findings(org)
        .exclude(pk__in=lookalikes)
        .exclude(pk__in=mail)
        .exclude(pk__in=cloud)
        .exclude(pk__in=register)
        .exclude(pk__in=pages)
        .exclude(pk__in=touched)
        .values_list("title", flat=True)
    )
    assert titles == {
        "New host name",
        "DMARC got worse",
        "Certificate expires soon",
        "Certificate from a new company",
        "Not in your inventory",  # what the check of the office network found (ADR 0011)
    }
    assert lookalikes.count() == 4  # the look-alike domains monitoring found (ADR 0010)
    # The DMARC reports: forged mail delivered, and a sender of yours that fails (ADR 0012).
    assert mail.count() == 2
    call_command("load_training_data", username="trainer", history=True)  # once only
    assert SurfaceSnapshot.objects.filter(organization=org).count() == 4


@pytest.mark.parametrize(
    ("change", "text", "fix"),
    [
        (
            compare.Change("host_removed", "old.example.com", before=["192.0.2.9"]),
            "No longer found in certificate logs or DNS.",
            "Delete any alias that still points to it.",
        ),
        (
            compare.Change("dns_changed", "www.example.com", before=["a"], after=["b"]),
            "Now points to b (was a).",
            "Confirm that you made this change.",
        ),
        (
            compare.Change("mail_servers_removed", SEED, before=["mx.example.com"], after=[]),
            "No longer lists a mail server (was mx.example.com).",
            "null MX record (RFC 7505)",
        ),
        (
            compare.Change("mail_servers_changed", SEED, before=[], after=["mx.example.com"]),
            "Now receives mail at mx.example.com.",
            "Confirm that this domain should receive mail.",
        ),
        (
            compare.Change("certificate_expiring", "a.example.com", date="2026-12-01", days=0),
            "The certificate expires today (2026-12-01).",
            "Renew it before 2026-12-01",
        ),
        (
            compare.Change("certificate_expiring", "a.example.com", date="2026-12-01", days=1),
            "The certificate expires on 2026-12-01, in 1 day.",
            "automate renewal",
        ),
        (
            compare.Change("certificate_expiring", "a.example.com", date="2026-11-01", days=-29),
            "The certificate expired on 2026-11-01.",
            "Renew it",
        ),
        (
            compare.Change("certificate_renewed", "a.example.com", date="2027-03-01"),
            "The certificate was renewed: valid until 2027-03-01.",
            "Nothing to do.",
        ),
        (
            compare.Change("check_regressed", SEED, check="tls"),
            "TLS got worse.",
            "Run the posture checks to see what to fix.",
        ),
        (
            compare.Change("check_fixed", "www.example.com", check="security_txt"),
            "security.txt passes again.",
            "Nothing to do.",
        ),
        (
            compare.Change("check_fixed", SEED, check="unknown_check"),
            "unknown_check passes again.",
            "Nothing to do.",
        ),
    ],
)
def test_every_change_reads_in_plain_language_with_a_first_fix(change, text, fix):
    assert change.text == text
    assert fix in change.first_fix
    assert change.label
    assert change.tone in {"fail", "warn", "info", "pass"}


def test_a_check_that_could_not_run_keeps_its_verdict_and_explanation(org):
    now = timezone.now()
    check(
        org, now - timedelta(days=8), {("vpn.example.com", "tls"): tls(40, now - timedelta(days=8))}
    )
    expiring = check(org, now - timedelta(days=1), {("vpn.example.com", "tls"): tls(12, now)})
    unreachable = ("error", "No HTTPS service could be reached on port 443.", "Check port 443.", {})
    photo = check(org, now, {("vpn.example.com", "tls"): unreachable})
    entry = photo.data["posture"]["hosts"]["vpn.example.com"]["checks"]["tls"]
    assert entry["status"] == "error"
    assert entry["settled"] == "fail"
    assert entry["expiry_only"] is True
    assert entry["error"].startswith("No HTTPS service")
    # Neither against yesterday nor against last week does "could not check" read as worse TLS.
    for older in (expiring, services.reference(org)[0]):
        found_kinds = [c.kind for c in compare.compare(older.data, photo.data, now=now)]
        assert "check_regressed" not in found_kinds
        assert "certificate_expiring" in found_kinds


def test_training_organizations_never_reach_the_internet(make_user, monkeypatch):
    import socket

    def offline(*args, **kwargs):
        raise AssertionError("a training organization reached the network")

    for name in ("connect", "connect_ex", "sendto", "send"):
        monkeypatch.setattr(socket.socket, name, offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    monkeypatch.setattr(socket, "create_connection", offline)
    make_user(username="trainer")
    call_command("load_training_data", username="trainer", history=True)
    org = Organization.objects.get(slug="saltmarsh-logistics-training")
    assert org.is_training
    before = services.latest(org)
    run = MonitoringRun.objects.create(organization=org, trigger=MonitoringRun.Trigger.MANUAL)
    services.run(run)  # no sources given: the recordings answer
    run.refresh_from_db()
    assert run.domains == 1
    assert not run.errors
    assert run.changes == 0
    assert run.important == 0  # the certificate was already expiring: a state, not news
    changes = compare.compare(before.data, services.latest(org).data)
    assert {c.kind for c in changes} == {"certificate_expiring"}
    posture.run(org)  # the daily posture job, offline too
    assert services.latest(org).changes == 0
