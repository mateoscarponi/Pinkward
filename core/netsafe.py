"""Outbound HTTPS to host names supplied by users, hardened against SSRF.

Follows the OWASP SSRF prevention guidance (research R8.4):

* only host names are accepted, never IP literals or full URLs;
* every resolved address must be globally routable, otherwise the request is refused;
* the connection goes to the address that was checked (no second DNS lookup, so DNS
  rebinding cannot swap it), while TLS is verified for the original host name;
* redirects are never followed; responses are size-limited and time-limited;
* compression is refused so a small response cannot expand into a large one.

Outside APIs (a model provider, ADR 0013; a cloud provider, ADR 0014; trackers, chat and
webhooks, ADR 0015) go through the same client, and only to the host names their connector
registers while it is configured (``register_api``): a connector that is not set up allows nothing.
One of them, the operator's own sign-in provider (ADR 0023), may live on a private network, and only
when the operator says so.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import ssl
import urllib.parse
import warnings
from collections.abc import Callable, Iterable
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


# The networks an office or a container uses inside. Loopback and link-local addresses, where a
# cloud machine keeps its own credentials, are never among them.
_OWN_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
# Cloud machines answer for their credentials at this address inside fc00::/7.
_CLOUD_METADATA = ipaddress.ip_address("fd00:ec2::254")


def is_own_network_address(address: IPAddress) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address != _CLOUD_METADATA and any(address in network for network in _OWN_NETWORKS)


def resolve_public_addresses(
    hostname: str, port: int = 443, *, own_network: bool = False
) -> list[IPAddress]:
    """Resolve *hostname* and return its addresses, refusing if any is not public.

    ``own_network`` also accepts the addresses of a private network.
    """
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
        if not (is_public_address(address) or (own_network and is_own_network_address(address))):
            raise UnsafeDestinationError(f"{hostname} resolves to a non-public address.")
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise FetchError(f"{hostname} has no addresses.")
    return addresses


def https_get(
    hostname: str,
    path: str,
    *,
    max_bytes: int = 4096,
    timeout: float = 5.0,
    address: str | None = None,
) -> FetchResult:
    """GET ``https://<hostname><path>`` with the protections described above."""
    return https_request(
        "GET", hostname, path, max_bytes=max_bytes, timeout=timeout, address=address
    )


def _chosen_address(hostname: str, address: str) -> IPAddress:
    """An address the caller already resolved, from several places: public, and for a host name
    (an ownership proof must not trust this computer's resolver alone)."""
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise UnsafeDestinationError("IP literals are not accepted; use a host name.")
    try:
        chosen = ipaddress.ip_address(address)
    except ValueError:
        raise UnsafeDestinationError(f"{hostname} was given an address that is not one.") from None
    if not is_public_address(chosen):
        raise UnsafeDestinationError(f"{hostname} resolves to a non-public address.")
    return chosen


_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")  # use fullmatch: "$" accepts a final newline
# Set by the client itself: a caller cannot replace them.
_FIXED_HEADERS = frozenset({"host", "user-agent", "accept-encoding", "content-length"})


def valid_header(name: str, value: str) -> bool:
    """A header the client can send as it is: a token for a name and a value on one line."""
    return bool(_HEADER_NAME.fullmatch(name)) and not any(ch in str(value) for ch in "\r\n\0")


def _merge_headers(*groups: dict[str, str] | None) -> dict[str, str]:
    """The headers of every group; a later name replaces an earlier one whatever its case."""
    merged: dict[str, str] = {}
    for group in groups:
        for name, value in (group or {}).items():
            for existing in [key for key in merged if key.lower() == name.lower()]:
                del merged[existing]
            merged[name] = value
    return merged


def https_request(
    method: str,
    hostname: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    max_bytes: int = 4096,
    timeout: float = 5.0,
    own_network: bool = False,
    address: str | None = None,
) -> FetchResult:
    """``method`` to ``https://<hostname><path>`` with the protections described above.

    ``headers`` are added to the client's own; ``Host``, ``User-Agent`` and ``Accept-Encoding``
    stay the client's. The connection waits at most 10 seconds, the answer ``timeout``.
    ``address`` connects to an address the caller resolved itself; it must be public, and the
    certificate must still be the host's.
    """
    # A tracker updates an issue with PATCH or PUT (ADR 0015). Nothing is ever deleted.
    if method not in ("GET", "POST", "PATCH", "PUT"):
        raise ValueError("only GET, POST, PATCH and PUT are sent")
    if not path.startswith("/") or "\\" in path or any(ch in path for ch in "\r\n"):
        raise ValueError("path must be an absolute path without control characters")
    extra = {}
    for name, value in (headers or {}).items():
        if not valid_header(name, value):
            raise ValueError("header names and values must be single-line tokens")
        if name.lower() not in _FIXED_HEADERS:
            extra[name] = str(value)
    if address is None:
        address = resolve_public_addresses(hostname, own_network=own_network)[0]
    else:
        address = _chosen_address(hostname, address)
    pool = urllib3.HTTPSConnectionPool(
        host=str(address),
        port=443,
        server_hostname=hostname,
        assert_hostname=hostname,
        cert_reqs="CERT_REQUIRED",
        ca_certs=certifi.where(),
        timeout=urllib3.Timeout(connect=min(timeout, 10.0), read=timeout),
        retries=False,
        maxsize=1,
    )
    try:
        response = pool.urlopen(
            method,
            path,
            body=body,
            headers=_merge_headers(
                {"Accept": "text/plain, */*;q=0.1"},
                extra,
                {
                    "Host": hostname,
                    "User-Agent": settings.OUTBOUND_USER_AGENT,
                    "Accept-Encoding": "identity",
                },
            ),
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


# --- Outside APIs ----------------------------------------------------------------------------

_API_HOSTS: dict[str, Callable[[], Iterable[str]]] = {}
_OWN_NETWORK_APIS: dict[str, Callable[[], bool]] = {}


_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def register_api(
    name: str,
    hosts: Callable[[], Iterable[str]],
    *,
    own_network: Callable[[], bool] | None = None,
) -> None:
    """Let connector ``name`` reach the host names ``hosts()`` returns, read at every request.

    A name that starts with ``*.`` allows exactly one more label in front of the rest, as in a TLS
    certificate: an API that puts a bucket name or an account number in its host names.

    ``own_network()`` says whether those hosts may have private addresses. It must read a setting
    of the operator, never something a member of an organization can change.
    """
    _API_HOSTS[name] = hosts
    if own_network is not None:
        _OWN_NETWORK_APIS[name] = own_network


def api_hosts(name: str) -> set[str]:
    source = _API_HOSTS.get(name)
    return {host.lower().rstrip(".") for host in source()} if source else set()


def api_allows(name: str, host: str) -> bool:
    """Whether connector ``name`` registered ``host``, as it is or under one of its ``*.`` names."""
    hosts = api_hosts(name)
    host = host.lower().rstrip(".")
    if host in hosts:
        return True
    label, _, rest = host.partition(".")
    return bool(rest) and bool(_LABEL.fullmatch(label)) and f"*.{rest}" in hosts


def api_request(
    api: str,
    method: str,
    url: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    max_bytes: int = 1024 * 1024,
    timeout: float = 60.0,
) -> FetchResult:
    """``method`` to an outside API that connector ``api`` registered, through ``https_request``."""
    host, path = split_https_url(url)
    if not api_allows(api, host):
        raise UnsafeDestinationError(f"{host} is not an endpoint of a configured connector.")
    # Said only when it is so: every other connector keeps the plain call.
    extra = {"own_network": True} if _OWN_NETWORK_APIS.get(api, bool)() else {}
    return https_request(
        method,
        host,
        path,
        body=body,
        headers=headers,
        max_bytes=max_bytes,
        timeout=timeout,
        **extra,
    )


def split_https_url(url: str) -> tuple[str, str]:
    """``https://host[:443]/path`` as (host, path). Anything else is refused: another scheme or
    port, an IP literal, credentials in the address, or a fragment."""
    try:
        parsed = urllib.parse.urlsplit(str(url).strip())
        port = parsed.port
    except ValueError:
        raise UnsafeDestinationError("Not a valid address.") from None
    if parsed.scheme != "https" or not parsed.hostname:
        raise UnsafeDestinationError("Only https:// addresses with a host name are accepted.")
    if parsed.username or parsed.password or parsed.fragment or port not in (None, 443):
        raise UnsafeDestinationError("Only port 443, without credentials or fragments.")
    host = parsed.hostname.lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise UnsafeDestinationError("IP literals are not accepted; use a host name.")
    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    return host, path


@dataclass(frozen=True)
class TlsInfo:
    trusted: bool
    error: str = ""
    version: str = ""
    cipher: str = ""
    not_before: datetime | None = None
    not_after: datetime | None = None
    issuer: str = ""  # the company that issued the certificate
    serial: str = ""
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


def _certificate_time(cert: dict, field: str) -> datetime | None:
    if not cert.get(field):
        return None
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(cert[field]), tz=UTC)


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
    cert = cert or {}
    issuer = dict(pair for part in cert.get("issuer", ()) for pair in part)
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
        not_before=_certificate_time(cert, "notBefore"),
        not_after=_certificate_time(cert, "notAfter"),
        issuer=issuer.get("organizationName") or issuer.get("commonName", ""),
        serial=cert.get("serialNumber", "").lower().lstrip("0"),
        legacy_versions=tuple(legacy),
        weak_ciphers=weak,
        forward_secrecy=_has_forward_secrecy(version or "", cipher or ""),
        unchecked_ciphers=unchecked,
    )
