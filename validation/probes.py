"""Probes for levels 1 to 3. Each one asks the egress guard first and sends as little as possible.

Level 1 (safe active): TCP connection, banner read without sending anything, TLS handshake, one
HTTP GET. Level 2 (non-intrusive checks): read-only requests that confirm a known weakness without
changing state. Level 3 (controlled simulation): one login attempt with a credential the owner
supplies for its own system; nothing is stored and no list is ever tried.
"""

from __future__ import annotations

import base64
import ssl
from dataclasses import dataclass, field

from django.conf import settings

from inventory.importers import clean_text

from .egress import EgressDenied, EgressGuard
from .models import Level, Probe

MAX_RESPONSE = 16 * 1024


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes


@dataclass
class Outcome:
    """What a check found. ``protocol`` feeds the classifier as a reported protocol tag."""

    issue: bool
    detail: str
    protocol: str = ""
    evidence: dict = field(default_factory=dict)


# --- Level 1 -------------------------------------------------------------------------------------


def tcp_connect(guard: EgressGuard, ip: str, port: int, *, protected=False) -> tuple[str, str]:
    """Return (outcome, banner). The banner is what the service says first, unprompted."""
    grant = guard.authorize(ip, port, level=Level.SAFE_ACTIVE, action="tcp", protected=protected)
    try:
        sock = guard.connect(grant)
    except ConnectionRefusedError:
        guard.record(grant, Probe.Outcome.CLOSED, action="tcp", level=Level.SAFE_ACTIVE)
        return Probe.Outcome.CLOSED, ""
    except OSError:
        guard.record(grant, Probe.Outcome.FILTERED, action="tcp", level=Level.SAFE_ACTIVE)
        return Probe.Outcome.FILTERED, ""
    banner = ""
    try:
        sock.settimeout(1.5)
        banner = clean_text(sock.recv(256).decode("latin-1"), 256)
    except OSError:
        banner = ""
    finally:
        sock.close()
    guard.record(grant, Probe.Outcome.OPEN, action="tcp", level=Level.SAFE_ACTIVE, detail=banner)
    return Probe.Outcome.OPEN, banner


def _tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # we read the certificate; trust is a posture check
    return context


def http_request(
    guard: EgressGuard,
    ip: str,
    port: int,
    *,
    hostname: str = "",
    path: str = "/",
    tls: bool | None = None,
    level: int = Level.SAFE_ACTIVE,
    action: str = "http",
    headers: dict[str, str] | None = None,
    protected: bool = False,
) -> HttpResponse:
    """One GET request, no redirects, response capped at 16 KB."""
    if not path.startswith("/") or any(ch in path for ch in "\r\n "):
        raise ValueError("unsafe path")
    grant = guard.authorize(
        ip, port, level=level, action=action, hostname=hostname, protected=protected
    )
    use_tls = tls if tls is not None else port in (443, 8443, 9443)
    host = hostname or (f"[{ip}]" if ":" in ip else ip)
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}",
        f"User-Agent: {settings.OUTBOUND_USER_AGENT}",
        "Accept: */*",
        "Connection: close",
    ]
    lines += [f"{name}: {value}" for name, value in (headers or {}).items()]
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    try:
        sock = guard.connect(grant)
    except OSError as exc:
        guard.record(grant, Probe.Outcome.CLOSED, action=action, level=level, detail=str(exc)[:80])
        raise
    try:
        if use_tls:
            sock = _tls_context().wrap_socket(sock, server_hostname=hostname or None)
        sock.settimeout(4)
        sock.sendall(request)
        data = b""
        while len(data) <= MAX_RESPONSE:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    finally:
        sock.close()
    head, _, body = data[:MAX_RESPONSE].partition(b"\r\n\r\n")
    status_line, *header_lines = head.decode("latin-1").split("\r\n")
    try:
        status = int(status_line.split()[1])
    except (IndexError, ValueError):
        status = 0
    parsed = {}
    for line in header_lines:
        name, sep, value = line.partition(":")
        if sep:
            parsed[name.strip().lower()] = value.strip()
    guard.record(grant, Probe.Outcome.OPEN, action=action, level=level, detail=f"HTTP {status}")
    return HttpResponse(status, parsed, body)


# --- Level 2: read-only checks -----------------------------------------------------------------


def _http_check(guard, ip, port, hostname, path, test, action):
    try:
        response = http_request(
            guard, ip, port, hostname=hostname, path=path, level=Level.NON_INTRUSIVE, action=action
        )
    except (OSError, ssl.SSLError):
        return None
    return test(response)


def check_directory_listing(guard, ip, port, hostname=""):
    def test(response):
        if response.status == 200 and b"<title>index of /" in response.body.lower():
            return Outcome(True, "The web root lists its files.", protocol="directory-listing")
        return Outcome(False, "No directory listing at the web root.")

    return _http_check(guard, ip, port, hostname, "/", test, "http-directory-listing")


def check_git_exposed(guard, ip, port, hostname=""):
    def test(response):
        if response.status == 200 and response.body.startswith(b"ref: "):
            return Outcome(
                True,
                "The .git folder is published: anyone can download the source and its history.",
                protocol="directory-listing",
                evidence={"path": "/.git/HEAD"},
            )
        return Outcome(False, "The .git folder is not published.")

    return _http_check(guard, ip, port, hostname, "/.git/HEAD", test, "http-git-exposed")


def check_elasticsearch_open(guard, ip, port, hostname=""):
    def test(response):
        if response.status == 200 and b'"cluster_name"' in response.body:
            return Outcome(
                True, "The cluster answers without authentication.", protocol="elasticsearch"
            )
        return Outcome(False, "The cluster requires authentication.")

    return _http_check(guard, ip, port, hostname, "/", test, "http-elasticsearch-open")


def check_docker_api_open(guard, ip, port, hostname=""):
    def test(response):
        if response.status == 200 and b'"ApiVersion"' in response.body:
            return Outcome(
                True, "The Docker API answers without authentication.", protocol="docker"
            )
        return Outcome(False, "The Docker API did not answer without authentication.")

    return _http_check(guard, ip, port, hostname, "/version", test, "http-docker-open")


def check_redis_open(guard, ip, port, hostname=""):
    """Send PING, a read-only command. ``+PONG`` means no authentication is required."""
    try:
        grant = guard.authorize(ip, port, level=Level.NON_INTRUSIVE, action="redis-ping")
    except EgressDenied:
        raise
    try:
        sock = guard.connect(grant)
    except OSError:
        return None
    try:
        sock.settimeout(2)
        sock.sendall(b"PING\r\n")
        reply = sock.recv(64)
    except OSError:
        reply = b""
    finally:
        sock.close()
    issue = reply.startswith(b"+PONG")
    guard.record(
        grant,
        Probe.Outcome.ISSUE if issue else Probe.Outcome.OK,
        action="redis-ping",
        level=Level.NON_INTRUSIVE,
    )
    if issue:
        return Outcome(True, "Redis answers commands without a password.", protocol="redis")
    return Outcome(False, "Redis requires authentication.")


# Checks keyed by fingerprint: each runs only against services classified (or listening) there.
CHECKS_BY_FINGERPRINT = {
    "directory-listing": (check_directory_listing, check_git_exposed),
    "elasticsearch": (check_elasticsearch_open,),
    "docker-engine-api": (check_docker_api_open,),
    "redis": (check_redis_open,),
}
WEB_CHECKS = (check_directory_listing, check_git_exposed)


# --- Level 3: controlled simulation ----------------------------------------------------------


def simulate_login(guard, ip, port, *, hostname, path, username, password) -> Outcome:
    """One HTTP Basic login attempt with a credential the owner supplied for its own system."""
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    response = http_request(
        guard,
        ip,
        port,
        hostname=hostname,
        path=path,
        level=Level.SIMULATION,
        action="http-login-once",
        headers={"Authorization": f"Basic {token}"},
    )
    if response.status in (200, 204, 301, 302):
        return Outcome(
            True,
            "The credential works: change it now.",
            protocol="admin-panel",
            evidence={"status": response.status},
        )
    return Outcome(
        False,
        f"The credential was refused (HTTP {response.status}).",
        evidence={"status": response.status},
    )
