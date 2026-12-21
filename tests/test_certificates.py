"""The certificates of the organization's names: who issues them and how they renew."""

from datetime import UTC, date, datetime, timedelta

import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse
from django.utils import timezone

from core import netsafe
from inventory import discovery
from inventory.models import Asset, DiscoveryRun
from monitoring import compare, services, snapshots
from orgs.models import Membership, Organization
from posture import certificates, checks
from posture import services as posture
from posture.models import Certificate
from remediation.models import Finding
from scopes.models import Scope

D = "example.com"
LE = "C=US, O=Let's Encrypt, CN=R11"
PAID = 'C=US, O="Paid Certificates, Inc.", CN=Paid TLS CA'


def entry(names, issuer=LE, serial="0A1", days=80, lasts=90):
    ends = datetime.now(UTC).replace(tzinfo=None, microsecond=0) + timedelta(days=days)
    return {
        "issuer_name": issuer,
        "name_value": names,
        "serial_number": serial,
        "not_before": (ends - timedelta(days=lasts)).isoformat(),
        "not_after": ends.isoformat(),
    }


@pytest.fixture
def org(db):
    org = Organization.objects.create(name="Acme", slug="acme")
    until = timezone.now() + timedelta(days=30)
    org.domain = Scope.objects.create(
        organization=org, kind=Scope.Kind.DOMAIN, value=D, verified_until=until
    )
    user = get_user_model().objects.create_user("ana", password="x")
    Membership.objects.create(user=user, organization=org, role=Membership.Role.VIEWER)
    return org


def discover(org, *entries, ct=None):
    """One discovery through the real pipeline, photo and findings included."""
    lookup = {(D, "A"): ["192.0.2.1"], ("www.example.com", "A"): ["192.0.2.2"]}
    return discovery.run_discovery(
        org.domain,
        ct=ct or (lambda domain: list(entries)),
        lookup=lambda name, rdtype: lookup.get((name, rdtype), []),
        rdap=lambda ip: {},
    )


# --- Reading -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "company"),
    [
        (LE, "Let's Encrypt"),
        (PAID, "Paid Certificates, Inc."),
        ("CN=Only A Name", "Only A Name"),
        ("CN=First, O=Company", "Company"),
        ("", ""),
    ],
)
def test_the_company_in_an_issuer_name(name, company):
    assert discovery.issuer_company(name) == company


def test_only_whole_records_about_own_names_are_kept_and_once():
    found = discovery.logged_certificates(
        [
            entry("www.example.com\n*.example.com\nother.example.org"),
            entry("www.example.com\n*.example.com", serial="a1"),  # the same one, logged again
            entry("notexample.com", serial="2"),
            {**entry("www.example.com", serial="3"), "not_after": "soon"},
            {"name_value": "www.example.com"},
            "junk",
        ],
        D,
    )
    assert [(c["issuer"], c["serial"], c["names"]) for c in found] == [
        ("Let's Encrypt", "a1", ["example.com", "www.example.com"])
    ]


def test_the_handshake_says_who_issued_the_certificate(monkeypatch):
    cert = {
        "issuer": ((("countryName", "US"),), (("organizationName", "Let's Encrypt"),)),
        "serialNumber": "0A1B",
        "notBefore": "Dec  1 00:00:00 2026 GMT",
        "notAfter": "Mar  1 00:00:00 2027 GMT",
    }
    monkeypatch.setattr(netsafe, "resolve_public_addresses", lambda host: ["203.0.113.1"])
    monkeypatch.setattr(netsafe, "_handshake", lambda *args: ("TLSv1.3", "X", cert))
    monkeypatch.setattr(netsafe, "_server_accepts", lambda *args: False)
    info = netsafe.tls_probe("www.example.com")
    assert (info.issuer, info.serial, info.not_before.day) == ("Let's Encrypt", "a1b", 1)


# --- The rules -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("day", "longest"),
    [
        (date(2026, 3, 14), 398),
        (date(2026, 3, 15), 200),
        (date(2027, 3, 14), 200),
        (date(2027, 3, 15), 100),
        (date(2029, 3, 14), 100),
        (date(2029, 3, 15), 47),
    ],
)
def test_the_longest_a_certificate_may_last(day, longest):
    assert certificates.longest_on(day) == longest


def test_the_calendar_starts_with_the_rule_in_force():
    steps = certificates.calendar(today=date(2026, 12, 20))
    assert [(s["days"], s["times"], s["ahead"]) for s in steps] == [
        (200, 2, False),
        (100, 4, True),
        (47, 8, True),
    ]
    assert [s["days"] for s in certificates.calendar(today=date(2030, 1, 1))] == [47]


# --- The inventory -------------------------------------------------------------------------------


def test_how_each_certificate_looks_renewed(org):
    discover(
        org,
        entry("www.example.com"),
        entry("vpn.example.com", issuer=PAID, serial="b", days=10, lasts=199),
        entry("mail.example.com", issuer=PAID, serial="c", days=20, lasts=90),
        entry("old.example.com", serial="d", days=-1),
    )
    rows = {row.names[0]: row for row in certificates.overview(org)}
    assert {name: row.label for name, row in rows.items()} == {
        "www.example.com": "Looks automatic",
        "vpn.example.com": "Looks renewed by hand",
        "mail.example.com": "Not known",
    }
    end = (timezone.now() + timedelta(days=10)).astimezone(UTC).date()
    assert f"at most {certificates.longest_on(end)} days" in rows["vpn.example.com"].advice


def test_a_replaced_certificate_is_shown_only_while_a_server_uses_it(org):
    old, new = entry("www.example.com", serial="1", days=20), entry("www.example.com", serial="2")
    discover(org, old, new)
    assert [row.serial for row in certificates.overview(org)] == ["2"]
    asset = Asset.objects.get(organization=org, identifier="www.example.com")

    def show(served):
        info = netsafe.TlsInfo(
            trusted=True,
            version="TLSv1.3",
            not_before=discovery.ct_time(served["not_before"]),
            not_after=discovery.ct_time(served["not_after"]),
            issuer="Let's Encrypt",
            serial=served["serial_number"],
        )
        result = checks.check_tls("www.example.com", lambda host: info, timezone.now())
        posture.store_results(org, [(asset, result)], now=timezone.now())
        return certificates.overview(org)

    first, second = show(old)
    assert "still shows this one" in first.advice
    assert (first.shown_by, second.shown_by) == (["www.example.com"], [])
    assert [row.shown_by for row in show(new)] == [["www.example.com"]]
    show(entry("www.example.com", serial="f"))  # one the logs do not list yet
    assert Certificate.objects.filter(serial="f", names=["www.example.com"]).exists()


def test_ended_certificates_are_forgotten(org):
    discover(org, entry("www.example.com", days=-31))
    assert not Certificate.objects.exists()


def test_only_members_see_the_page_and_only_verified_domains(client, org):
    discover(org, entry("www.example.com"))
    url = reverse("posture:certificates", args=[org.slug])
    stranger = get_user_model().objects.create_user("eve", password="x")
    client.force_login(stranger)
    assert client.get(url).status_code in (403, 404)
    client.force_login(get_user_model().objects.get(username="ana"))
    page = client.get(url).content.decode()
    assert "www.example.com" in page
    assert "Looks automatic" in page
    Scope.objects.update(verified_until=timezone.now() - timedelta(days=1))
    page = client.get(url).content.decode()
    assert "www.example.com" not in page
    assert "None known yet" in page


# --- A company never seen before ----------------------------------------------------------------


def change(old, new):
    return compare._new_issuers(old, new)


def test_what_counts_as_a_new_company():
    old = {"www.example.com": ["A"], "vpn.example.com": ["B"]}
    assert change(old, {**old, "www.example.com": ["A", "C"]}) == ["www.example.com (C)"]
    assert change(old, {**old, "www.example.com": ["A", "B"]}) == ["www.example.com (B)"]
    assert change(old, {**old, "new.example.com": ["A"]}) == []  # a new host is its own change
    assert change(old, {**old, "new.example.com": ["C"]}) == ["new.example.com (C)"]
    assert change({}, old) == []  # the first ones are the baseline


def test_a_new_company_opens_a_finding_that_the_owner_confirms(org):
    keys = Finding.objects.filter(organization=org, fingerprint_id="change:certificate-new-issuer")
    first, paid = entry("www.example.com"), entry("www.example.com", issuer=PAID, serial="b")
    discover(org, first)
    assert not keys.exists()
    discover(org, first, paid)
    finding = keys.get()
    assert finding.asset.identifier == D
    assert "www.example.com (Paid Certificates, Inc.)" in finding.change["text"]
    assert "Paid Certificates, Inc." in finding.steps.first().detail
    other = entry("example.com", issuer="O=Third Authority", serial="c")
    discover(org, first, paid, other)
    text = keys.get().change["text"]
    assert "Paid Certificates, Inc." in text  # still nobody explained it
    assert "Third Authority" in text
    Finding.objects.update(status=Finding.Status.MITIGATED)
    discover(org, first)
    assert keys.get().status == Finding.Status.RESOLVED
    discover(org, first, paid)
    assert keys.get().status == Finding.Status.RESOLVED  # a photo never forgets a company


def test_silent_logs_and_older_photos_are_no_news(org):
    def silent(domain):
        raise ValueError("no answer")

    discover(org, entry("www.example.com"))
    discover(org, ct=silent)
    data = services.latest(org).data
    assert data["domains"][D]["issuers"]["www.example.com"] == ["Let's Encrypt"]
    del data["domains"][D]["issuers"]  # a photo from before issuers were kept
    run = DiscoveryRun.objects.latest("pk")
    found = discovery.collect(
        D,
        ct=lambda domain: [entry("www.example.com", issuer=PAID)],
        lookup=lambda name, rdtype: [],
        rdap=lambda ip: {},
    )
    newer = snapshots.with_discovery(
        data,
        seed=D,
        scope_id=org.domain.pk,
        run_id=run.pk,
        found=found,
        scopes=[org.domain],
        taken_at=timezone.now(),
    )
    assert "issuer_added" not in {item.kind for item in compare.compare(data, newer)}
