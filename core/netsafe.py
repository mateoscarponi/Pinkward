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


def _handshake(address: str, hostname: str, context: ssl.SSLContext, timeout: float):
    with socket.create_connection((address, 443), timeout=timeout) as sock:  # noqa: SIM117
        with context.wrap_socket(sock, server_hostname=hostname) as tls:
            return tls.version(), (tls.cipher() or ("",))[0], tls.getpeercert()


def tls_probe(hostname: str, *, timeout: float = 5.0) -> TlsInfo:
    """Read what a visitor's browser sees of the TLS service on port 443 of *hostname*.

    One normal handshake, plus one handshake each limited to TLS 1.0 and TLS 1.1 to learn whether
    the server still accepts them. Nothing is sent after the handshake.
    """
    address = str(resolve_public_addresses(hostname)[0])
    context = ssl.create_default_context(cafile=certifi.where())
    try:
        version, cipher, cert = _handshake(address, hostname, context, timeout)
    except ssl.SSLCertVerificationError as exc:
        return TlsInfo(trusted=False, error=exc.verify_message or "certificate not trusted")
    except (ssl.SSLError, OSError) as exc:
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
    return TlsInfo(
        trusted=True,
        version=version or "",
        cipher=cipher or "",
        not_after=not_after,
        legacy_versions=tuple(legacy),
    )
