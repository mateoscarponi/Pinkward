from datetime import UTC, datetime

import pytest
import requests

from core import netsafe
from notices import contacts

SECURITY_TXT = """# Our security contacts
Contact: mailto:security@example.org
Contact: https://example.org/report
Contact: mailto:not-an-email
Expires: 2027-01-01T00:00:00Z
Preferred-Languages: en, es
"""

BOOTSTRAP = {
    "services": [
        [["192.0.0.0/8"], ["http://rdap.example.net/rdap/", "https://rdap.example.net/rdap/"]],
        [["192.0.2.0/24"], ["https://rdap.specific.example/"]],
    ]
}
RDAP_RECORD = {
    "entities": [
        {
            "handle": "ORG-1",
            "roles": ["registrant"],
            "vcardArray": ["vcard", [["email", {}, "text", "noc@example.org"]]],
            "entities": [
                {
                    "handle": "ABUSE-1",
                    "roles": ["abuse"],
                    "vcardArray": [
                        "vcard",
                        [
                            ["version", {}, "text", "4.0"],
                            ["email", {}, "text", "Abuse@Example.org"],
                        ],
                    ],
                }
            ],
        }
    ]
}


@pytest.fixture(autouse=True)
def _clear_cache():
    from django.core.cache import cache

    cache.clear()


def test_security_txt_parsing():
    emails, expired = contacts.parse_security_txt(
        SECURITY_TXT, now=datetime(2026, 11, 27, tzinfo=UTC)
    )
    assert emails == ["security@example.org"]
    assert expired is False
    _, expired_later = contacts.parse_security_txt(
        SECURITY_TXT, now=datetime(2027, 6, 1, tzinfo=UTC)
    )
    assert expired_later is True


def test_security_txt_is_fetched_with_the_safe_client(monkeypatch):
    seen = {}

    def fake_get(host, path, max_bytes):
        seen.update(host=host, path=path)
        return netsafe.FetchResult(200, SECURITY_TXT.encode(), False, "1.1.1.1")

    monkeypatch.setattr(netsafe, "https_get", fake_get)
    found = contacts.security_txt_contacts("example.org")
    assert seen == {"host": "example.org", "path": "/.well-known/security.txt"}
    assert [c.email for c in found] == ["security@example.org"]
    assert found[0].source == "security_txt"


def test_security_txt_failures_return_nothing(monkeypatch):
    def unsafe(*args, **kwargs):
        raise netsafe.UnsafeDestinationError("private")

    monkeypatch.setattr(netsafe, "https_get", unsafe)
    assert contacts.security_txt_contacts("internal.example") == []


def test_rdap_bootstrap_uses_longest_https_prefix():
    assert (
        contacts.rdap_base_url("192.0.2.10", fetch=lambda url: BOOTSTRAP)
        == "https://rdap.specific.example/"
    )
    assert (
        contacts.rdap_base_url("192.9.9.9", fetch=lambda url: BOOTSTRAP)
        == "https://rdap.example.net/rdap/"
    )


def test_rdap_abuse_role_is_extracted_from_nested_entities():
    def fetch(url):
        return BOOTSTRAP if url.endswith("ipv4.json") else RDAP_RECORD

    found = contacts.rdap_abuse_contacts("192.0.2.10", fetch=fetch)
    assert [c.email for c in found] == ["abuse@example.org"]
    assert "ABUSE-1" in found[0].detail


def test_rdap_errors_return_nothing():
    def fail(url):
        raise requests.ConnectionError("offline")

    assert contacts.rdap_abuse_contacts("192.0.2.10", fetch=fail) == []


def test_discover_combines_sources_without_duplicates(monkeypatch):
    monkeypatch.setattr(
        contacts,
        "security_txt_contacts",
        lambda host: [contacts.Contact("security@example.org", "security_txt", host)],
    )
    monkeypatch.setattr(
        contacts,
        "rdap_abuse_contacts",
        lambda ip: [contacts.Contact("abuse@example.org", "rdap_abuse", "rdap")],
    )
    found = contacts.discover(ip="192.0.2.10", hostname="plc.example.org")
    assert [c.email for c in found] == ["security@example.org", "abuse@example.org"]
    assert {c.source for c in found} == {"security_txt", "rdap_abuse"}
