"""Probes for levels 1 to 3. Each one asks the egress guard first and sends as little as possible.

Level 1 (safe active): TCP connection, banner read without sending anything, TLS handshake, one
HTTP GET. Level 2 (non-intrusive checks): read-only requests that confirm a known weakness without
changing state. Level 3 (controlled simulation): one login attempt with a credential the owner
supplies for its own system; nothing is stored and no list is ever tried.
"""

from __future__ import annotations

import base64
import hashlib
import re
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
    tls_version: str = ""
    tls_cipher: str = ""
    cert_sha256: str = ""

    @property
    def title(self) -> str:
        match = re.search(rb"<title[^>]*>(.*?)</title>", self.body, re.I | re.S)
        return clean_text(match.group(1).decode("utf-8", errors="replace"), 80) if match else ""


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
    use_tls = tls if tls is not None else port in HTTPS_PORTS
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
    tls_version = tls_cipher = cert_sha256 = ""
    try:
        if use_tls:
            sock = _tls_context().wrap_socket(sock, server_hostname=hostname or None)
            tls_version = sock.version() or ""
            tls_cipher = (sock.cipher() or ("",))[0]
            cert_sha256 = hashlib.sha256(sock.getpeercert(binary_form=True) or b"").hexdigest()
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
    detail = f"HTTP {status}" + (f" over {tls_version} {tls_cipher}" if tls_version else "")
    guard.record(grant, Probe.Outcome.OPEN, action=action, level=level, detail=detail)
    return HttpResponse(status, parsed, body, tls_version, tls_cipher, cert_sha256)


HTTP_PORTS = (80, 8000, 8080, 8081, 8888)
HTTPS_PORTS = (443, 4443, 8443, 9443, 10000, 10443)


def identify(guard, ip: str, port: int):
    """Level 1 on an open web port: one HTTP request, over TLS where the port expects it.

    Returns (product, banner) for the classifier: the Server header and page title, and a short
    summary of the protocol, status and TLS handshake. Nothing else is requested.
    """
    if port not in HTTP_PORTS and port not in HTTPS_PORTS:
        return None
    try:
        response = http_request(guard, ip, port, tls=port in HTTPS_PORTS, action="http-identify")
    except (OSError, ssl.SSLError):
        return None
    product = clean_text(f"{response.headers.get('server', '')} {response.title}", 120)
    banner = f"HTTP {response.status}"
    if response.tls_version:
        banner += f"; {response.tls_version} {response.tls_cipher}"
        banner += f"; cert sha256 {response.cert_sha256[:16]}"
    return product, clean_text(banner, 256)


# --- Level 2: read-only checks -----------------------------------------------------------------


def _http_check(guard, ip, port, hostname, path, test, action):
    try:
        response = http_request(
            guard, ip, port, hostname=hostname, path=path, level=Level.NON_INTRUSIVE, action=action
        )
    except (OSError, ssl.SSLError):
        return None
    if response.status == 0 or response.status >= 500:
        return None  # not HTTP, or the server is failing: that says nothing about the weakness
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
    if not reply:
        guard.record(
            grant,
            Probe.Outcome.ERROR,
            action="redis-ping",
            level=Level.NON_INTRUSIVE,
            detail="no reply",
        )
        return None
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


# --- Level 3: is an administration panel reachable? -----------------------------------------

# Well-known locations of the panels in the web-admin-panel fingerprint, with the text their login
# page shows. One GET each; nothing is submitted, so no account can be locked.
ADMIN_PANELS = (
    ("/phpmyadmin/", b"phpmyadmin"),
    ("/manager/html", b"tomcat"),
    ("/login", b"jenkins"),
    ("/adminer.php", b"adminer"),
    ("/wp-login.php", b"wordpress"),
)


def check_admin_panels(guard, ip, port, hostname=""):
    found = []
    for path, marker in ADMIN_PANELS:
        try:
            response = http_request(
                guard,
                ip,
                port,
                hostname=hostname,
                path=path,
                level=Level.SIMULATION,
                action="http-admin-panel",
            )
        except (OSError, ssl.SSLError):
            continue
        if response.status in (200, 401) and marker in response.body.lower():
            found.append(path)
    if found:
        return Outcome(
            True,
            f"An administration panel is reachable from the internet: {', '.join(found)}.",
            protocol="admin-panel",
            evidence={"paths": found},
        )
    return Outcome(False, "No administration panel answered at the usual locations.")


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
