"""SPF limits, where reports go, who may issue certificates and when the domain ends."""

from datetime import UTC, datetime, timedelta

import dns.exception
import dns.resolver
import pytest
import requests

from core import netsafe
from notices import contacts
from posture import checks
from tests.test_posture import NX, lookup_from, page

NOW = datetime(2026, 12, 20, tzinfo=UTC)
D = "example.com"


def spf(**names):
    """``example_com="..."`` becomes the SPF record of example.com; hosts have an address."""
    records = {(name.replace("_", "."), "TXT"): [f"v=spf1 {v}"] for name, v in names.items()}

    def lookup(name, rdtype):
        if (name, rdtype) in records:
            return records[(name, rdtype)]
        return NX if name.startswith("gone.") else (["192.0.2.1"] if rdtype != "TXT" else [])

    return checks.check_spf_lookups(D, lookup)


def test_spf_counts_like_a_receiver():
    result = spf(
        example_com="include:a.test include:b.test ip4:192.0.2.0/24 mx -all",
        a_test="include:c.test ip4:192.0.2.1 ~all",
        c_test="a exists:%{i}.x.test ?all",
        b_test="redirect=c.test",
    )
    # 1 mx + a(1) + c(1) + 2 + b(1) + c(1) + 2
    assert (result.status, result.evidence["lookups"]) == (checks.WARN, 9)
    assert result.evidence["by_include"] == {"a.test": 4, "b.test": 4}


@pytest.mark.parametrize(
    ("record", "status", "words"),
    [
        ("mx a -all", checks.PASS, "2 DNS lookups"),
        ("ip4:192.0.2.1 redirect=nothing.test -all", checks.PASS, "0 DNS lookups"),
        (" ".join(f"a:h{i}.test" for i in range(10)) + " -all", checks.WARN, "One more"),
        (" ".join(f"a:h{i}.test" for i in range(11)) + " -all", checks.FAIL, "limit is 10"),
        ("a:gone.a.test a:gone.b.test a:gone.c.test -all", checks.FAIL, "do not exist"),
        ("include:nothing.test -all", checks.FAIL, "nothing.test"),
    ],
)
def test_spf_limits(record, status, words):
    result = spf(example_com=record)
    assert result.status == status
    assert words in result.summary


def test_spf_loops_and_floods_end():
    assert spf(example_com="include:a.test -all", a_test="include:example.com -all").evidence
    many = {f"n{i}_test": f"include:n{i + 1}.test " * 9 for i in range(30)}
    assert spf(example_com="include:n0.test -all", **many).evidence["lookups"] < 40


@pytest.mark.parametrize(
    ("rua", "more", "status"),
    [
        ("", {}, checks.WARN),
        ("mailto:d@example.com!10m", {}, checks.PASS),
        ("mailto:d@reports.example.com", {("reports.example.com", "A"): []}, checks.PASS),
        ("mailto:d@example.net", {}, checks.WARN),
        (
            "mailto:d@example.net",
            {("example.com._report._dmarc.example.net", "TXT"): ["v=DMARC1"]},
            checks.PASS,
        ),
        ("mailto:d@example.com, mailto:d@gone.test", {("gone.test", "A"): NX}, checks.FAIL),
    ],
)
def test_where_dmarc_reports_go(rua, more, status):
    records = {
        ("_dmarc.example.com", "TXT"): [f"v=DMARC1; p=none; rua={rua}"],
        ("example.com", "A"): ["192.0.2.1"],
        ("example.net", "A"): [],
        **more,
    }
    assert checks.check_dmarc_reports(D, lookup_from(records)).status == status


def test_reports_about_encrypted_mail():
    tls, sts = ("_smtp._tls.example.com", "TXT"), ("_mta-sts.example.com", "TXT")

    def status(records):
        return checks.check_tls_reports(D, lookup_from(records)).status

    assert status({}) == checks.INFO
    assert status({sts: ["v=STSv1; id=1"]}) == checks.WARN
    assert status({tls: ["v=TLSRPTv1; rua=nobody"]}) == checks.WARN
    assert status({tls: ["v=TLSRPTv1; rua=mailto:t@example.com"]}) == checks.PASS


@pytest.mark.parametrize(
    ("servers", "mode", "status"),
    [
        (["10 mx.example.com"], "enforce", checks.PASS),
        (["10 a.mail.test"], "enforce", checks.PASS),
        (["10 a.b.mail.test"], "enforce", checks.FAIL),
        (["10 mx.example.com", "20 old.example.com"], "enforce", checks.FAIL),
        (["20 old.example.com"], "testing", checks.WARN),
        (["0 "], "enforce", checks.PASS),
    ],
)
def test_the_mail_policy_covers_the_real_servers(servers, mode, status):
    policy = f"version: STSv1\nmode: {mode}\nmx: mx.example.com\nmx: *.mail.test\nmax_age: 1\n"
    records = {("_mta-sts.example.com", "TXT"): ["v=STSv1; id=1"], (D, "MX"): servers}
    result = checks.check_mta_sts(D, lookup_from(records), lambda h, p: page(body=policy.encode()))
    assert result.status == status


@pytest.mark.parametrize(
    ("records", "status", "words"),
    [
        ({}, checks.INFO, "Any certificate company"),
        ({("example.com", "CAA"): ['0 iodef "mailto:a@example.com"']}, checks.INFO, "not limit"),
        ({("example.com", "CAA"): ['0 issue "ca.test; x=1"']}, checks.PASS, "ca.test"),
        ({("example.com", "CAA"): ['0 issue ";"']}, checks.PASS, "nobody"),
    ],
)
def test_who_may_issue_certificates(records, status, words):
    result = checks.check_caa("shop.example.com", lookup_from(records))
    assert result.status == status
    assert words in result.summary


@pytest.mark.parametrize(
    ("days", "status"),
    [(-3, checks.FAIL), (10, checks.FAIL), (30, checks.WARN), (300, checks.PASS)],
)
def test_the_end_of_the_registration(days, status):
    dates = {"domain": D, "expiration": NOW + timedelta(days=days)}
    assert checks.check_domain_expiry(D, lambda name: dates, NOW).status == status


def test_a_registry_that_says_nothing_or_fails():
    def broken(name):
        raise requests.ConnectionError("down")

    assert checks.check_domain_expiry(D, lambda name: None, NOW).status == checks.INFO
    assert checks.check_domain_expiry(D, broken, NOW).status == checks.ERROR


def test_the_registry_is_asked_for_the_registered_name():
    asked = []

    def fetch(url):
        asked.append(url)
        if "iana" in url:
            return {"services": [[["com"], ["https://rdap.test/"]]]}
        if url.endswith("shop.example.com"):
            response = requests.Response()
            response.status_code = 404
            raise requests.HTTPError(response=response)
        return {"events": [{"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"}]}

    found = contacts.domain_dates("shop.example.com", fetch=fetch)
    ends = datetime(2027, 8, 13, 4, tzinfo=UTC)
    assert found == {"domain": D, "expiration": ends, "statuses": []}
    assert asked[1:] == [
        "https://rdap.test/domain/shop.example.com",
        "https://rdap.test/domain/example.com",
    ]
    assert contacts.domain_dates("example.zz", fetch=fetch) is None


def test_dns_silence_is_not_a_missing_record(monkeypatch):
    class Silent:
        def resolve(self, name, rdtype):
            raise dns.exception.Timeout

    class Empty:
        def resolve(self, name, rdtype):
            raise dns.resolver.NoAnswer

    def down(*args):
        raise netsafe.FetchError("down")

    monkeypatch.setattr(checks, "_resolver", Silent)
    results = checks.run_domain_checks(D, dates=lambda name: None, now=NOW)
    assert {r.status for r in results if r.check.id not in ("domain_expiry", "domain_lock")} == {
        checks.ERROR
    }
    assert (
        checks.run_hostname_checks("www.example.com", cnames=["x.test"], fetch=down, probe=down)[
            0
        ].status
        == "error"
    )
    monkeypatch.setattr(checks, "_resolver", Empty)
    assert checks.check_spf(D, checks.dns_lookup).status == checks.FAIL
