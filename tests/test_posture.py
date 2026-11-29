"""Posture checks (iteration 8)."""

from datetime import UTC, datetime, timedelta

import pytest
from django.urls import reverse
from django.utils import timezone

from core import netsafe
from core.models import AuditEvent
from inventory.models import Asset
from orgs.models import Membership
from posture import checks, services
from posture.models import CheckResult
from scopes.models import Scope
from tests.test_inventory_import import verified_scope

NOW = datetime(2026, 11, 28, tzinfo=UTC)
NX = checks.NXDOMAIN


def lookup_from(records):
    def lookup(name, rdtype):
        return records.get((name, rdtype), NX if rdtype in ("A", "AAAA") else [])

    return lookup


def page(status=200, body=b"", **headers):
    return netsafe.FetchResult(status, body, False, "192.0.2.1", headers)


GOOD_HEADERS = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
}


@pytest.mark.parametrize(
    ("records", "status"),
    [
        ([], checks.FAIL),
        (["v=spf1 -all", "v=spf1 ~all"], checks.FAIL),
        (["v=spf1 +all"], checks.FAIL),
        (["v=spf1 include:mail.example.net ?all"], checks.WARN),
        (["v=spf1 include:mail.example.net"], checks.WARN),
        (["v=spf1 include:mail.example.net ~all"], checks.WARN),
        (["v=spf1 ip4:192.0.2.0/24 -all", "google-site-verification=x"], checks.PASS),
    ],
)
def test_spf(records, status):
    result = checks.check_spf("example.com", lookup_from({("example.com", "TXT"): records}))
    assert result.status == status
    assert result.check.csf_function == "Protect"


@pytest.mark.parametrize(
    ("record", "status"),
    [
        (None, checks.FAIL),
        ("v=DMARC1; p=none; rua=mailto:d@example.com", checks.WARN),
        ("v=DMARC1; p=quarantine; pct=50", checks.WARN),
        ("v=DMARC1; p=quarantine", checks.PASS),
        ("v=DMARC1; p=reject", checks.PASS),
    ],
)
def test_dmarc(record, status):
    records = {("_dmarc.example.com", "TXT"): [record]} if record else {}
    assert checks.check_dmarc("example.com", lookup_from(records)).status == status


def test_dkim_bimi_and_dnssec():
    lookup = lookup_from(
        {
            ("selector1._domainkey.example.com", "TXT"): ["v=DKIM1; k=rsa; p=MIIB"],
            ("default._bimi.example.com", "TXT"): ["v=BIMI1; l=https://example.com/logo.svg"],
            ("example.com", "DS"): ["2371 13 2 abcd"],
        }
    )
    assert checks.check_dkim("example.com", lookup).evidence["selectors"] == ["selector1"]
    assert checks.check_bimi("example.com", lookup).status == checks.PASS
    assert checks.check_dnssec("example.com", lookup).status == checks.PASS
    empty = lookup_from({})
    assert checks.check_dkim("example.com", empty).status == checks.INFO
    assert checks.check_bimi("example.com", empty).status == checks.INFO
    assert checks.check_dnssec("example.com", empty).status == checks.WARN


def test_mta_sts():
    record = {("_mta-sts.example.com", "TXT"): ["v=STSv1; id=2026"]}
    assert checks.check_mta_sts("example.com", lookup_from({}), None).status == checks.WARN

    def enforce(host, path):
        assert (host, path) == ("mta-sts.example.com", "/.well-known/mta-sts.txt")
        return page(body=b"version: STSv1\nmode: enforce\nmx: mx.example.com\nmax_age: 604800\n")

    assert checks.check_mta_sts("example.com", lookup_from(record), enforce).status == checks.PASS

    def testing(host, path):
        return page(body=b"version: STSv1\nmode: testing\n")

    assert checks.check_mta_sts("example.com", lookup_from(record), testing).status == checks.WARN
    assert (
        checks.check_mta_sts("example.com", lookup_from(record), lambda h, p: page(404)).status
        == checks.FAIL
    )

    def broken(host, path):
        raise netsafe.FetchError("down")

    assert checks.check_mta_sts("example.com", lookup_from(record), broken).status == checks.FAIL


def tls(**kwargs):
    defaults = {
        "trusted": True,
        "version": "TLSv1.3",
        "cipher": "TLS_AES_128_GCM_SHA256",
        "not_after": NOW + timedelta(days=90),
    }
    return lambda host: netsafe.TlsInfo(**{**defaults, **kwargs})


def test_tls():
    assert checks.check_tls("www.example.com", tls(), NOW).status == checks.PASS
    assert (
        checks.check_tls("www.example.com", tls(trusted=False, error="expired"), NOW).status
        == checks.FAIL
    )
    assert (
        checks.check_tls("www.example.com", tls(not_after=NOW + timedelta(days=3)), NOW).status
        == checks.FAIL
    )
    assert (
        checks.check_tls("www.example.com", tls(not_after=NOW + timedelta(days=20)), NOW).status
        == checks.WARN
    )
    legacy = checks.check_tls("www.example.com", tls(legacy_versions=("TLSv1",)), NOW)
    assert legacy.status == checks.WARN
    assert "TLSv1" in legacy.summary

    def unreachable(host):
        raise netsafe.FetchError("refused")

    assert checks.check_tls("www.example.com", unreachable, NOW).status == checks.ERROR


def test_headers():
    assert checks.check_headers("h", lambda h, p: page(**GOOD_HEADERS)).status == checks.PASS
    weak = {**GOOD_HEADERS, "strict-transport-security": "max-age=60"}
    result = checks.check_headers("h", lambda h, p: page(**weak))
    assert result.status == checks.WARN
    assert "180 days" in result.fix
    result = checks.check_headers("h", lambda h, p: page())
    assert result.status == checks.FAIL
    assert len(result.evidence["missing"]) == 5

    def broken(h, p):
        raise netsafe.UnsafeDestinationError("private")

    assert checks.check_headers("h", broken).status == checks.ERROR


def test_security_txt():
    good = b"Contact: mailto:security@example.com\nExpires: 2027-06-01T00:00:00Z\n"
    assert checks.check_security_txt("h", lambda h, p: page(body=good), NOW).status == checks.PASS
    lower_z = b"Contact: https://example.com/report\nExpires: 2027-06-01T00:00:00z\n"
    assert (
        checks.check_security_txt("h", lambda h, p: page(body=lower_z), NOW).status == checks.PASS
    )
    expired = b"Contact: mailto:security@example.com\nExpires: 2026-01-01T00:00:00Z\n"
    assert (
        checks.check_security_txt("h", lambda h, p: page(body=expired), NOW).status == checks.WARN
    )
    assert checks.check_security_txt("h", lambda h, p: page(404), NOW).status == checks.WARN


def test_dangling_cname_stops_further_checks():
    lookup = lookup_from({("live.provider.example.net", "A"): ["192.0.2.5"]})
    assert (
        checks.check_dangling_cname("a.example.com", ["live.provider.example.net"], lookup).status
        == checks.PASS
    )
    results = checks.run_hostname_checks(
        "old.example.com",
        cnames=["gone.provider.example.net"],
        lookup=lookup,
        fetch=None,
        probe=None,
        now=NOW,
    )
    assert [r.status for r in results] == [checks.FAIL]
    assert "no longer exists" in results[0].summary


@pytest.mark.django_db
def test_run_stores_results_and_keeps_the_first_failure_date(client, member):
    user, org, _ = member(role=Membership.Role.ANALYST)
    domain = verified_scope(org, "example.com", kind=Scope.Kind.DOMAIN)
    now = timezone.now()
    common = {"organization": org, "scope": domain, "first_seen": now, "last_seen": now}
    Asset.objects.create(kind=Asset.Kind.DOMAIN, identifier="example.com", **common)
    Asset.objects.create(
        kind=Asset.Kind.HOSTNAME,
        identifier="www.example.com",
        details={"a": ["192.0.2.10"]},
        **common,
    )
    Asset.objects.create(
        kind=Asset.Kind.HOSTNAME,
        identifier="mx.mail.example.net",
        status=Asset.Status.CANDIDATE,
        details={"a": ["192.0.2.11"]},
        first_seen=now,
        last_seen=now,
        organization=org,
    )
    sources = {
        "lookup": lookup_from({}),
        "fetch": lambda h, p: page(**GOOD_HEADERS),
        "probe": tls(),
    }
    counts = services.run(org, user=user, **sources)
    assert counts["fail"] >= 2  # no SPF, no DMARC
    assert not CheckResult.objects.filter(asset__identifier="mx.mail.example.net").exists()
    spf = CheckResult.objects.get(check_id="spf")
    first = spf.first_failed_at
    assert first is not None
    services.run(org, user=user, **sources)
    spf.refresh_from_db()
    assert spf.first_failed_at == first
    assert 0 < services.score(org) < 100
    assert AuditEvent.objects.filter(action="posture.run").count() == 2

    client.force_login(user)
    body = client.get(reverse("posture:overview", args=[org.slug])).content.decode()
    assert "There is no SPF record" in body
    assert "CSF PR.PS-01" in body
    assert "Email and Web Browser Protections" in body
    assert "rfc7208" in body


@pytest.mark.django_db
def test_run_view_requires_analyst_and_membership(client, member, monkeypatch):
    viewer, org, _ = member(role=Membership.Role.VIEWER)
    client.force_login(viewer)
    assert client.post(reverse("posture:run", args=[org.slug])).status_code in (403, 404)
    analyst, _, _ = member(role=Membership.Role.ANALYST, org=org)
    monkeypatch.setattr(
        services, "run", lambda org, **kw: dict.fromkeys(CheckResult.Status.values, 0)
    )
    client.force_login(analyst)
    assert client.post(reverse("posture:run", args=[org.slug])).status_code == 302
    outsider, _, _ = member()
    client.force_login(outsider)
    assert client.get(reverse("posture:overview", args=[org.slug])).status_code == 404
    assert services.score(org) is None


def test_tls_ciphers_follow_rfc_9325():
    broken = checks.check_tls("h", tls(weak_ciphers=("RC4",)), NOW)
    assert broken.status == checks.FAIL
    assert "RC4" in broken.summary
    assert "Disable NULL, export, anonymous and RC4" in broken.fix
    weak = checks.check_tls("h", tls(weak_ciphers=("3DES", "static RSA")), NOW)
    assert weak.status == checks.WARN
    assert "3DES, static RSA" in weak.summary
    no_fs = checks.check_tls(
        "h", tls(version="TLSv1.2", cipher="AES256-SHA", forward_secrecy=False), NOW
    )
    assert no_fs.status == checks.WARN
    assert "forward secrecy" in no_fs.summary
    several = checks.check_tls(
        "h",
        tls(weak_ciphers=("RC4",), legacy_versions=("TLSv1",), not_after=NOW + timedelta(days=20)),
        NOW,
    )
    assert several.status == checks.FAIL
    for part in ("RC4", "TLSv1", "30 days"):
        assert part in several.summary
    assert checks.CHECKS["tls"].source == "tls"
    assert checks.SOURCES["tls"].endswith("rfc9325")
    assert checks.check_tls("h", tls(), NOW).evidence["weak_ciphers"] == []


def test_every_non_passing_result_has_a_fix(monkeypatch):
    def unreachable(*args):
        raise netsafe.FetchError("down")

    results = [
        checks.check_tls("h", unreachable, NOW),
        checks.check_headers("h", unreachable),
        checks.check_security_txt("h", unreachable, NOW),
        checks.check_mta_sts(
            "example.com",
            lookup_from({("_mta-sts.example.com", "TXT"): ["v=STSv1; id=1"]}),
            unreachable,
        ),
    ]
    results += checks.run_domain_checks("example.com", lookup=lookup_from({}), fetch=unreachable)
    for result in results:
        if result.status != checks.PASS:
            assert result.fix, (result.check.id, result.status)
        assert checks.SOURCES[result.check.source].startswith("https://")
