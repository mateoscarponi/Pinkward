"""Outbound HTTPS to host names supplied by users, hardened against SSRF.

Follows the OWASP SSRF prevention guidance (research R8.4):

* only host names are accepted, never IP literals or full URLs;
* every resolved address must be globally routable, otherwise the request is refused;
* the connection goes to the address that was checked (no second DNS lookup, so DNS
  rebinding cannot swap it), while TLS is verified for the original host name;
* redirects are never followed; responses are size-limited and time-limited;
* compression is refused so a small response cannot expand into a large one.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import ssl
import warnings
from dataclasses import dataclass, field
from datetime import UTC, datetime

import certifi
import urllib3
from django.conf import settings

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class UnsafeDestinationError(Exception):
    """The host resolves to an address the platform must never contact."""


class FetchError(Exception):
    """The request could not be completed."""


@dataclass(frozen=True)
class FetchResult:
    status: int
    body: bytes
    truncated: bool
    address: str
    headers: dict[str, str] = field(default_factory=dict)


def is_public_address(address: IPAddress) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_global and not address.is_multicast


def resolve_public_addresses(hostname: str, port: int = 443) -> list[IPAddress]:
    """Resolve *hostname* and return its addresses, refusing if any is not public."""
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise UnsafeDestinationError("IP literals are not accepted; use a host name.")
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        raise FetchError(f"Cannot resolve {hostname}.") from exc
    addresses: list[IPAddress] = []
    for info in infos:
        address = ipaddress.ip_address(info[4][0])
        if not is_public_address(address):
            raise UnsafeDestinationError(f"{hostname} resolves to a non-public address.")
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise FetchError(f"{hostname} has no addresses.")
    return addresses


def https_get(
    hostname: str, path: str, *, max_bytes: int = 4096, timeout: float = 5.0
) -> FetchResult:
    """GET ``https://<hostname><path>`` with the protections described above."""
    if not path.startswith("/") or "\\" in path or any(ch in path for ch in "\r\n"):
        raise ValueError("path must be an absolute path without control characters")
    address = resolve_public_addresses(hostname)[0]
    pool = urllib3.HTTPSConnectionPool(
        host=str(address),
        port=443,
        server_hostname=hostname,
        assert_hostname=hostname,
        cert_reqs="CERT_REQUIRED",
        ca_certs=certifi.where(),
        timeout=urllib3.Timeout(connect=timeout, read=timeout),
        retries=False,
        maxsize=1,
    )
    try:
        response = pool.urlopen(
            "GET",
            path,
            headers={
                "Host": hostname,
                "User-Agent": settings.OUTBOUND_USER_AGENT,
                "Accept": "text/plain, */*;q=0.1",
                "Accept-Encoding": "identity",
            },
            redirect=False,
            preload_content=False,
        )
        try:
            body = response.read(max_bytes + 1, decode_content=False) or b""
        finally:
            response.close()
    except urllib3.exceptions.HTTPError as exc:
        raise FetchError(f"Request to {hostname} failed: {exc.__class__.__name__}.") from exc
    finally:
        pool.close()
    return FetchResult(
        status=response.status,
        body=body[:max_bytes],
        truncated=len(body) > max_bytes,
        address=str(address),
        headers={
            key.lower(): value for key, value in (getattr(response, "headers", None) or {}).items()
        },
    )


@dataclass(frozen=True)
class TlsInfo:
    trusted: bool
    error: str = ""
    version: str = ""
    cipher: str = ""
    not_after: datetime | None = None
    legacy_versions: tuple[str, ...] = ()
    weak_ciphers: tuple[str, ...] = ()  # families the server accepted
    forward_secrecy: bool = True  # the normal handshake used an ephemeral key exchange
    unchecked_ciphers: tuple[str, ...] = ()  # families the server did not answer for


# Cipher families RFC 9325 (BCP 195) forbids ("MUST NOT") or discourages ("SHOULD NOT"), as IANA
# cipher suite codes. They are offered in a hand-built TLS 1.2 ClientHello, so the check does not
# depend on which suites the local crypto library still implements. Only the server's choice in its
# ServerHello is read; the connection is closed before any key exchange.
FORBIDDEN_CIPHERS = (
    ("NULL", (0x0001, 0x0002, 0x003B, 0xC006, 0xC010, 0xC015)),
    ("export", (0x0003, 0x0006, 0x0008, 0x000B, 0x000E, 0x0011, 0x0014, 0x0017, 0x0019)),
    (
        "anonymous",
        (0x0018, 0x001A, 0x001B, 0x0034, 0x003A, 0x006C, 0x006D, 0x00A6, 0x00A7, 0xC018, 0xC019),
    ),
    ("RC4", (0x0004, 0x0005, 0xC002, 0xC007, 0xC00C, 0xC011)),
)
DISCOURAGED_CIPHERS = (
    ("3DES", (0x000A, 0x0013, 0x0016, 0xC008, 0xC012)),
    ("static RSA", (0x002F, 0x0035, 0x003C, 0x003D, 0x009C, 0x009D)),
)
_GROUPS = (0x001D, 0x0017, 0x0018)  # x25519, secp256r1, secp384r1
_SIGNATURES = (
    0x0403,
    0x0503,
    0x0603,
    0x0804,
    0x0805,
    0x0806,
    0x0401,
    0x0501,
    0x0601,
    0x0201,
    0x0203,
)


def _client_hello(hostname: str, suites) -> bytes:
    """A TLS 1.2 ClientHello offering only *suites* (RFC 5246, with SNI from RFC 6066)."""

    def u16(value):
        return value.to_bytes(2, "big")

    def vector(data, size=2):
        return len(data).to_bytes(size, "big") + data

    name = hostname.encode("idna")
    extensions = b"".join(
        [
            u16(0x0000) + vector(vector(b"\x00" + vector(name))),
            u16(0x000A) + vector(vector(b"".join(u16(g) for g in _GROUPS))),
            u16(0x000B) + vector(vector(b"\x00", 1)),
            u16(0x000D) + vector(vector(b"".join(u16(a) for a in _SIGNATURES))),
            u16(0xFF01) + vector(b"\x00"),
        ]
    )
    body = (
        b"\x03\x03"
        + os.urandom(32)
        + b"\x00"
        + vector(b"".join(u16(code) for code in suites))
        + b"\x01\x00"
        + vector(extensions)
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + vector(handshake)


def _read_exact(sock, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


def _chosen_suite(sock) -> int | None:
    """The cipher suite in the server's ServerHello, or None for an alert or anything else."""
    header = _read_exact(sock, 5)
    if len(header) < 5 or header[0] != 0x16:
        return None
    record = _read_exact(sock, min(int.from_bytes(header[3:5], "big"), 16384))
    if len(record) < 39 or record[0] != 0x02:
        return None
    session_length = record[38]
    offset = 39 + session_length
    if len(record) < offset + 2:
        return None
    return int.from_bytes(record[offset : offset + 2], "big")


def _server_accepts(address: str, hostname: str, suites, timeout: float) -> bool | None:
    """True if the server picks one of *suites*, False if it refuses, None if it does not answer."""
    try:
        with socket.create_connection((address, 443), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(_client_hello(hostname, suites))
            chosen = _chosen_suite(sock)
    except OSError:
        return None
    return chosen in suites


def _weak_ciphers(address: str, hostname: str, timeout: float) -> tuple[tuple, tuple]:
    weak, unchecked = [], []
    for name, suites in FORBIDDEN_CIPHERS + DISCOURAGED_CIPHERS:
        accepted = _server_accepts(address, hostname, suites, timeout)
        if accepted is None:
            unchecked.append(name)
        elif accepted:
            weak.append(name)
    return tuple(weak), tuple(unchecked)


def _has_forward_secrecy(version: str, cipher: str) -> bool:
    return version == "TLSv1.3" or "ECDHE" in cipher or "DHE" in cipher


def _handshake(address: str, hostname: str, context: ssl.SSLContext, timeout: float):
    with socket.create_connection((address, 443), timeout=timeout) as sock:  # noqa: SIM117
        with context.wrap_socket(sock, server_hostname=hostname) as tls:
            return tls.version(), (tls.cipher() or ("",))[0], tls.getpeercert()


def tls_probe(hostname: str, *, timeout: float = 5.0) -> TlsInfo:
    """Read what a visitor's browser sees of the TLS service on port 443 of *hostname*.

    One normal handshake, one handshake each limited to TLS 1.0 and TLS 1.1, and one ClientHello
    per weak cipher family to learn whether the server would still pick it. The ClientHello probes
    stop at the server's answer; nothing else is sent.
    """
    address = str(resolve_public_addresses(hostname)[0])
    context = ssl.create_default_context(cafile=certifi.where())
    try:
        version, cipher, cert = _handshake(address, hostname, context, timeout)
    except ssl.SSLCertVerificationError as exc:
        return TlsInfo(trusted=False, error=exc.verify_message or "certificate not trusted")
    except ssl.SSLError as exc:
        # A modern client found nothing in common. If the server answers old, weak suites,
        # that is the finding; otherwise it is simply not reachable over TLS.
        weak, unchecked = _weak_ciphers(address, hostname, timeout)
        if weak:
            return TlsInfo(
                trusted=False,
                error="no modern cipher suite in common",
                weak_ciphers=weak,
                forward_secrecy=False,
                unchecked_ciphers=unchecked,
            )
        raise FetchError(f"TLS connection to {hostname} failed: {exc.__class__.__name__}.") from exc
    except OSError as exc:
        raise FetchError(f"TLS connection to {hostname} failed: {exc.__class__.__name__}.") from exc
    not_after = None
    if cert and cert.get("notAfter"):
        not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), tz=UTC)
    legacy = []
    for name, protocol in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        old.check_hostname = False
        old.verify_mode = ssl.CERT_NONE
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                old.minimum_version = old.maximum_version = protocol
            old.set_ciphers("ALL:@SECLEVEL=0")
            _handshake(address, hostname, old, timeout)
        except (ssl.SSLError, OSError, ValueError):
            continue
        legacy.append(name)
    weak, unchecked = _weak_ciphers(address, hostname, timeout)
    return TlsInfo(
        trusted=True,
        version=version or "",
        cipher=cipher or "",
        not_after=not_after,
        legacy_versions=tuple(legacy),
        weak_ciphers=weak,
        forward_secrecy=_has_forward_secrecy(version or "", cipher or ""),
        unchecked_ciphers=unchecked,
    )
