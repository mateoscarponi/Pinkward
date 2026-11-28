import ipaddress
import socket

import pytest
import urllib3

from core import netsafe


def fake_getaddrinfo(*addresses):
    def _resolve(host, port, type=0, **kwargs):
        return [
            (socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port))
            for a in addresses
        ]

    return _resolve


@pytest.mark.parametrize(
    "address",
    [
        "10.0.0.5",
        "127.0.0.1",
        "169.254.169.254",  # cloud metadata endpoint
        "192.168.1.1",
        "100.64.0.1",  # carrier-grade NAT
        "224.0.0.1",
        "::1",
        "fd00::1",
        "::ffff:10.0.0.1",  # IPv4-mapped private address
        "192.0.2.10",  # documentation range: not routable either
    ],
)
def test_non_public_addresses_are_refused(monkeypatch, address):
    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo(address))
    with pytest.raises(netsafe.UnsafeDestinationError):
        netsafe.resolve_public_addresses("example.org")


def test_any_private_answer_refuses_the_whole_name(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo("1.1.1.1", "10.0.0.1"))
    with pytest.raises(netsafe.UnsafeDestinationError):
        netsafe.resolve_public_addresses("example.org")


def test_public_addresses_are_returned_once(monkeypatch):
    monkeypatch.setattr(
        socket, "getaddrinfo", fake_getaddrinfo("1.1.1.1", "1.1.1.1", "2606:4700:4700::1111")
    )
    assert [str(a) for a in netsafe.resolve_public_addresses("example.org")] == [
        "1.1.1.1",
        "2606:4700:4700::1111",
    ]


def test_ip_literals_are_refused():
    with pytest.raises(netsafe.UnsafeDestinationError):
        netsafe.resolve_public_addresses("1.1.1.1")


def test_resolution_failure_is_a_fetch_error(monkeypatch):
    def fail(*args, **kwargs):
        raise socket.gaierror("nope")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    with pytest.raises(netsafe.FetchError):
        netsafe.resolve_public_addresses("does-not-exist.example")


class FakeResponse:
    def __init__(self, status=200, body=b""):
        self.status = status
        self._body = body
        self.closed = False

    def read(self, amt=None, decode_content=None):
        return self._body[:amt]

    def close(self):
        self.closed = True


@pytest.fixture
def fake_pool(monkeypatch):
    calls = {}
    response = FakeResponse(body=b"token-value")

    class FakePool:
        def __init__(self, **kwargs):
            calls["pool"] = kwargs

        def urlopen(self, method, url, **kwargs):
            calls["request"] = {"method": method, "url": url, **kwargs}
            if isinstance(calls.get("raise"), Exception):
                raise calls["raise"]
            return calls.get("response", response)

        def close(self):
            calls["closed"] = True

    monkeypatch.setattr(
        netsafe,
        "resolve_public_addresses",
        lambda host, port=443: [ipaddress.ip_address("1.1.1.1")],
    )
    monkeypatch.setattr(netsafe.urllib3, "HTTPSConnectionPool", FakePool)
    return calls


def test_https_get_pins_the_checked_address_and_verifies_tls(fake_pool):
    result = netsafe.https_get("example.org", "/.well-known/exposure-ownership/abc")
    pool, request = fake_pool["pool"], fake_pool["request"]
    assert pool["host"] == "1.1.1.1"
    assert pool["server_hostname"] == "example.org"
    assert pool["assert_hostname"] == "example.org"
    assert pool["cert_reqs"] == "CERT_REQUIRED"
    assert pool["retries"] is False
    assert request["redirect"] is False
    assert request["headers"]["Host"] == "example.org"
    assert request["headers"]["Accept-Encoding"] == "identity"
    assert result.body == b"token-value"
    assert not result.truncated
    assert fake_pool["closed"]


def test_https_get_truncates_large_bodies(fake_pool):
    fake_pool["response"] = FakeResponse(body=b"x" * 5000)
    result = netsafe.https_get("example.org", "/", max_bytes=4096)
    assert result.truncated
    assert len(result.body) == 4096


def test_redirects_are_returned_not_followed(fake_pool):
    fake_pool["response"] = FakeResponse(status=302, body=b"")
    assert netsafe.https_get("example.org", "/").status == 302


def test_transport_errors_become_fetch_errors(fake_pool):
    fake_pool["raise"] = urllib3.exceptions.HTTPError("boom")
    with pytest.raises(netsafe.FetchError):
        netsafe.https_get("example.org", "/")


@pytest.mark.parametrize("path", ["relative", "/a\r\nInjected: header", "/a\\b"])
def test_unsafe_paths_are_rejected(path):
    with pytest.raises(ValueError, match="path"):
        netsafe.https_get("example.org", path)


def test_tls_probe_reads_the_handshake_and_legacy_versions(monkeypatch):
    import ssl

    monkeypatch.setattr(
        netsafe, "resolve_public_addresses", lambda host: [ipaddress.ip_address("93.184.215.14")]
    )
    calls = []

    def handshake(address, hostname, context, timeout):
        calls.append(context.maximum_version)
        if context.maximum_version == ssl.TLSVersion.TLSv1_1:
            raise ssl.SSLError("refused")
        return "TLSv1.3", "TLS_AES_128_GCM_SHA256", {"notAfter": "Jun  1 00:00:00 2027 GMT"}

    monkeypatch.setattr(netsafe, "_handshake", handshake)
    info = netsafe.tls_probe("www.example.com")
    assert info.trusted
    assert info.version == "TLSv1.3"
    assert info.not_after.year == 2027
    assert info.legacy_versions == ("TLSv1",)
    assert len(calls) == 3


def test_tls_probe_reports_untrusted_certificates_and_failures(monkeypatch):
    import ssl

    monkeypatch.setattr(
        netsafe, "resolve_public_addresses", lambda host: [ipaddress.ip_address("93.184.215.14")]
    )

    def untrusted(*args):
        error = ssl.SSLCertVerificationError("bad")
        error.verify_message = "certificate has expired"
        raise error

    monkeypatch.setattr(netsafe, "_handshake", untrusted)
    info = netsafe.tls_probe("www.example.com")
    assert not info.trusted
    assert info.error == "certificate has expired"

    def refused(*args):
        raise ConnectionRefusedError

    monkeypatch.setattr(netsafe, "_handshake", refused)
    with pytest.raises(netsafe.FetchError):
        netsafe.tls_probe("www.example.com")
