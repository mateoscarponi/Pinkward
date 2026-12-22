import ipaddress
import socket

import pytest
import urllib3
from django.conf import settings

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
        lambda host, port=443, own_network=False: [ipaddress.ip_address("1.1.1.1")],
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


def test_https_get_connects_to_an_address_the_caller_resolved(fake_pool):
    """An ownership proof resolves the name from several places and chooses the address."""
    result = netsafe.https_get("example.org", "/x", address="9.9.9.9")
    assert fake_pool["pool"]["host"] == "9.9.9.9"
    assert fake_pool["pool"]["assert_hostname"] == "example.org"  # the certificate is still checked
    assert result.address == "9.9.9.9"
    for host, address in (
        ("example.org", "10.0.0.5"),
        ("example.org", "127.0.0.1"),
        ("example.org", "not-an-address"),
        ("9.9.9.9", "9.9.9.9"),
        ("example.org", "198.51.100.7"),  # a documentation address is not a public one
    ):
        with pytest.raises(netsafe.UnsafeDestinationError):
            netsafe.https_get(host, "/x", address=address)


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


def test_https_request_posts_a_body_with_the_callers_headers(fake_pool):
    netsafe.https_request(
        "POST",
        "example.org",
        "/v1/messages?version=2",
        body=b'{"a": 1}',
        headers={
            "accept": "application/json",
            "X-Example": "1",
            "Host": "elsewhere.example.net",
            "user-agent": "something else",
        },
        timeout=60.0,
    )
    request, pool = fake_pool["request"], fake_pool["pool"]
    assert (request["method"], request["url"], request["body"]) == (
        "POST",
        "/v1/messages?version=2",
        b'{"a": 1}',
    )
    # The caller's Accept replaces the default one; Host and User-Agent stay the client's.
    assert request["headers"] == {
        "accept": "application/json",
        "X-Example": "1",
        "Host": "example.org",
        "User-Agent": settings.OUTBOUND_USER_AGENT,
        "Accept-Encoding": "identity",
    }
    assert (pool["timeout"].connect_timeout, pool["timeout"].read_timeout) == (10.0, 60.0)


@pytest.mark.parametrize(
    ("method", "headers", "message"),
    [
        ("DELETE", {}, "only GET, POST, PATCH and PUT"),
        ("POST", {"X-Bad\r\nInjected": "1"}, "header"),
        ("POST", {"X Example": "1"}, "header"),
        ("POST", {"X-Example\n": "1"}, "header"),  # "$" would let a final newline through
        ("POST", {"X-Example": "1\r\nInjected: header"}, "header"),
        ("POST", {"X-Example": "1\x00"}, "header"),
    ],
)
def test_https_request_refuses_other_methods_and_unsafe_headers(method, headers, message):
    with pytest.raises(ValueError, match=message):
        netsafe.https_request(method, "example.org", "/", headers=headers)


def test_api_requests_reach_only_registered_hosts(fake_pool, monkeypatch):
    monkeypatch.setitem(netsafe._API_HOSTS, "example-api", lambda: ["API.Example.org."])
    with pytest.raises(netsafe.UnsafeDestinationError, match="not an endpoint"):
        netsafe.api_request("example-api", "POST", "https://other.example.org/v1", body=b"{}")
    netsafe.api_request(
        "example-api",
        "POST",
        "https://api.example.org/v1/items",
        body=b'{"name": "x"}',
        headers={"content-type": "application/json; charset=utf-8", "accept": "application/json"},
    )
    request = fake_pool["request"]
    assert request["body"] == b'{"name": "x"}'
    assert request["headers"]["content-type"] == "application/json; charset=utf-8"
    assert request["headers"]["accept"] == "application/json"
    assert "Accept" not in request["headers"]  # each header once, as the caller wrote it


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
    monkeypatch.setattr(netsafe, "_server_accepts", lambda *args: False)
    info = netsafe.tls_probe("www.example.com")
    assert info.trusted
    assert info.version == "TLSv1.3"
    assert info.not_after.year == 2027
    assert info.legacy_versions == ("TLSv1",)
    assert info.forward_secrecy
    assert info.weak_ciphers == ()
    assert info.unchecked_ciphers == ()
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


def test_tls_probe_reports_weak_cipher_families(monkeypatch):
    import ssl

    monkeypatch.setattr(
        netsafe, "resolve_public_addresses", lambda host: [ipaddress.ip_address("93.184.215.14")]
    )
    answers = {"RC4": True, "3DES": True, "static RSA": True, "NULL": None}
    families = dict(netsafe.FORBIDDEN_CIPHERS + netsafe.DISCOURAGED_CIPHERS)

    def accepts(address, hostname, suites, timeout):
        name = next(n for n, codes in families.items() if codes == suites)
        return answers.get(name, False)

    def handshake(address, hostname, context, timeout):
        if context.maximum_version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
            raise ssl.SSLError("protocol version")
        return "TLSv1.2", "AES256-GCM-SHA384", {}

    monkeypatch.setattr(netsafe, "_server_accepts", accepts)
    monkeypatch.setattr(netsafe, "_handshake", handshake)
    info = netsafe.tls_probe("www.example.com")
    assert info.weak_ciphers == ("RC4", "3DES", "static RSA")
    assert info.unchecked_ciphers == ("NULL",)
    assert not info.forward_secrecy

    def modern_fails(address, hostname, context, timeout):
        raise ssl.SSLError("no shared cipher")

    monkeypatch.setattr(netsafe, "_handshake", modern_fails)
    info = netsafe.tls_probe("www.example.com")
    assert not info.trusted
    assert info.weak_ciphers == ("RC4", "3DES", "static RSA")
    monkeypatch.setattr(netsafe, "_server_accepts", lambda *args: False)
    with pytest.raises(netsafe.FetchError):
        netsafe.tls_probe("www.example.com")


def test_client_hello_offers_exactly_the_requested_suites():
    hello = netsafe._client_hello("www.example.com", (0x000A, 0xC012))
    assert hello[:3] == b"\x16\x03\x01"
    assert int.from_bytes(hello[3:5], "big") == len(hello) - 5
    body = hello[9:]
    assert body[:2] == b"\x03\x03"
    offset = 2 + 32 + 1
    length = int.from_bytes(body[offset : offset + 2], "big")
    assert body[offset + 2 : offset + 2 + length] == b"\x00\x0a\xc0\x12"
    assert b"www.example.com" in hello


class _Answer:
    def __init__(self, data):
        self.data = data

    def recv(self, n):
        chunk, self.data = self.data[:n], self.data[n:]
        return chunk


def _server_hello(suite: bytes, session: bytes = b"\x00") -> bytes:
    body = b"\x03\x03" + b"r" * 32 + session + suite + b"\x00"
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message


def test_server_hello_parsing():
    assert netsafe._chosen_suite(_Answer(_server_hello(b"\xc0\x12", b"\x20" + b"s" * 32))) == 0xC012
    assert netsafe._chosen_suite(_Answer(b"\x15\x03\x03\x00\x02\x02\x28")) is None
    assert netsafe._chosen_suite(_Answer(b"")) is None
    assert netsafe._chosen_suite(_Answer(b"\x16\x03\x03\x00\x05\x02\x00")) is None


def test_server_accepts_reads_the_choice_and_handles_refusals(monkeypatch):
    sent = []

    class Sock(_Answer):
        def settimeout(self, value):
            pass

        def sendall(self, data):
            sent.append(data)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(
        netsafe.socket, "create_connection", lambda addr, timeout: Sock(_server_hello(b"\x00\x0a"))
    )
    assert netsafe._server_accepts("93.184.215.14", "www.example.com", (0x000A,), 2.0) is True
    assert netsafe._server_accepts("93.184.215.14", "www.example.com", (0x002F,), 2.0) is False
    assert len(sent) == 2

    def refused(addr, timeout):
        raise ConnectionRefusedError

    monkeypatch.setattr(netsafe.socket, "create_connection", refused)
    assert netsafe._server_accepts("93.184.215.14", "www.example.com", (0x000A,), 2.0) is None


def test_forward_secrecy_detection():
    assert netsafe._has_forward_secrecy("TLSv1.3", "TLS_AES_128_GCM_SHA256")
    assert netsafe._has_forward_secrecy("TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256")
    assert not netsafe._has_forward_secrecy("TLSv1.2", "AES128-SHA")
