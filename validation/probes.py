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
import time
from dataclasses import dataclass, field
from typing import NamedTuple

from django.conf import settings

from inventory.importers import clean_text
from knowledge import signs

from . import files
from .egress import EgressDenied, EgressGuard
from .models import Level, Probe

MAX_RESPONSE = 16 * 1024
LONGEST_ANSWER = 20  # seconds, for a server that sends its answer drop by drop


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    tls_version: str = ""
    tls_cipher: str = ""
    cert_sha256: str = ""
    ended: bool = True  # False: we stopped reading before the server finished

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
    limit: int = MAX_RESPONSE,
    note: str = "",
) -> HttpResponse:
    """One GET request, no redirects, response capped at ``limit`` bytes.

    ``note`` follows the platform's own name in ``User-Agent`` and never replaces it (ADR 0006)."""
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
        f"User-Agent: {settings.OUTBOUND_USER_AGENT} {note}".rstrip(),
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
        ended = False
        deadline = time.monotonic() + LONGEST_ANSWER
        while len(data) <= limit and time.monotonic() < deadline:
            try:
                chunk = sock.recv(4096)
            except TimeoutError:
                if not data:
                    raise
                break  # a stream that stays open: what it said first is enough
            if not chunk:
                ended = True
                break
            data += chunk
    finally:
        sock.close()
    head, _, body = data[:limit].partition(b"\r\n\r\n")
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
    return HttpResponse(status, parsed, body, tls_version, tls_cipher, cert_sha256, ended)


# Where a plain web request makes sense: the usual web ports, and those of the products in
# ``knowledge/signs.yaml`` that speak HTTP on a port of their own.
HTTP_PORTS = (80, 3000, 5000, 5678, 6333, 7860, 8000, 8080, 8081, 8111, 8265, 8888, 11434)
KUBELET_PORT = 10250
HTTPS_PORTS = (443, 4443, 6443, 8443, 9443, 10000, KUBELET_PORT, 10443)


class Seen(NamedTuple):
    """What one plain request tells: the text for the classifier, a short summary, and the
    product it recognised (``knowledge/signs.yaml``), with its version when it says it."""

    product: str
    banner: str
    sign: signs.Sign | None = None
    version: str = ""


def _recognise(response: HttpResponse) -> tuple[signs.Sign, str] | None:
    body = response.body.decode("utf-8", errors="replace")
    return signs.recognise(response.headers, response.title, body)


def identify(guard, ip: str, port: int, hostname: str = "") -> Seen | None:
    """Level 1 on an open web port: one HTTP request, over TLS where the port expects it.

    Returns the Server header and page title for the classifier, a short summary of the protocol,
    status and TLS handshake, and the product, when it introduces itself. Nothing else is asked.
    """
    if port not in HTTP_PORTS and port not in HTTPS_PORTS:
        return None
    try:
        response = http_request(
            guard,
            ip,
            port,
            hostname=hostname,
            tls=port in HTTPS_PORTS,
            action="http-identify",
        )
    except (OSError, ssl.SSLError):
        return None
    product = clean_text(f"{response.headers.get('server', '')} {response.title}", 120)
    banner = f"HTTP {response.status}"
    if response.tls_version:
        banner += f"; {response.tls_version} {response.tls_cipher}"
        banner += f"; cert sha256 {response.cert_sha256[:16]}"
    sign, version = _recognise(response) or (None, "")
    return Seen(product, clean_text(banner, 256), sign, clean_text(version, 80))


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


def _file_check(item: files.Forgotten):
    """One request for one file that should not be there; a second one only when it answers."""

    def ask(guard, ip, port, hostname, path):
        response = http_request(
            guard,
            ip,
            port,
            hostname=hostname,
            path=path,
            level=Level.NON_INTRUSIVE,
            action="http-forgotten-file",
            headers={"Range": f"bytes=0-{files.FIRST_BYTES - 1}"},
        )
        return None if response.status == 0 or response.status >= 500 else response

    def check(guard, ip, port, hostname=""):
        try:
            response = ask(guard, ip, port, hostname, item.path)
            if response is None:
                return None
            if not item.is_in(response):
                return Outcome(False, f"{item.path} is not published.")
            anything = ask(guard, ip, port, hostname, files.impossible_name(item.path))
        except (OSError, ssl.SSLError):
            return None
        if anything is None:
            return None
        if item.is_in(anything):
            return Outcome(False, "The site gives the same answer to any address.")
        return Outcome(True, f"Anyone can download {item.what}.", protocol=item.problem)

    check.__name__ = f"check_file{re.sub('[^a-z]+', '_', item.path.lower())}"
    return check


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


def check_kubernetes(guard, ip, port, hostname=""):
    """One question each part of Kubernetes answers to anyone by design, so an answer proves that
    the port can be reached and nothing about who may give orders."""
    path = "/healthz" if port == KUBELET_PORT else "/version"

    def test(response):
        kubelet = port == KUBELET_PORT and response.body.strip() == b"ok"
        if response.status == 200 and (kubelet or b'"gitVersion"' in response.body):
            return Outcome(True, "Kubernetes answers from the internet.", protocol="kubernetes")
        if response.status in (401, 403) and b'"apiVersion"' in response.body:
            return Outcome(
                True, "Kubernetes answers and asks for an identity.", protocol="kubernetes"
            )
        return Outcome(False, "Kubernetes did not answer.")

    return _http_check(guard, ip, port, hostname, path, test, "http-kubernetes")


def check_registry_open(guard, ip, port, hostname=""):
    """``/v2/`` is the first request of every container tool: 401 when a login is needed."""

    def test(response):
        header = "docker-distribution-api-version" in response.headers
        if response.status == 200 and (header or response.body.strip() == b"{}"):
            return Outcome(
                True, "The registry answers without a login.", protocol="container-registry"
            )
        return Outcome(False, "No container registry answered without a login.")

    return _http_check(guard, ip, port, hostname, "/v2/", test, "http-registry-open")


def check_mcp_open(guard, ip, port, hostname=""):
    """Whether an MCP server (tools for AI agents) answers without authorization (R19.4).

    Two GETs, no session and no message: the older transport announces its address in a stream,
    the current one explains the protocol error. A protected server says 401 to both. The tools
    are never listed and never called.
    """
    answered = False
    for path in ("/mcp", "/sse"):
        try:
            response = http_request(
                guard,
                ip,
                port,
                hostname=hostname,
                path=path,
                level=Level.NON_INTRUSIVE,
                action="http-mcp-open",
            )
        except (OSError, ssl.SSLError):
            continue
        answered = answered or 0 < response.status < 500
        stream = response.status == 200 and b"event: endpoint" in response.body
        refusal = response.status in (400, 405, 406) and b'"jsonrpc"' in response.body
        if stream or refusal:
            return Outcome(True, "An MCP server answers without authorization.", protocol="mcp")
    if not answered:
        return None
    return Outcome(False, "No MCP server answered without authorization.")


@dataclass
class ProductAnswer:
    version: str = ""
    confirmed: bool = False
    open: str = ""  # what it means that it answered without a login


def ask_product(guard, ip, port, sign: signs.Sign, hostname="") -> ProductAnswer:
    """The read-only questions of one product (``signs.yaml``): its version, and whether it
    answers without a login. The answers are read here and only these facts are kept."""
    result = ProductAnswer()
    for ask in sign.ask:
        try:
            response = http_request(
                guard,
                ip,
                port,
                hostname=hostname,
                path=ask.path,
                level=Level.NON_INTRUSIVE,
                action="http-product",
            )
        except (OSError, ssl.SSLError):
            continue
        body = response.body.decode("utf-8", errors="replace")
        confirmed, version = signs.answer(ask, response.status, body)
        if confirmed:
            result.confirmed = True
            result.version = result.version or clean_text(version, 80)
            result.open = result.open or ask.open
    return result


# For these, asking for a login first is the fix.
LOGIN_IS_THE_FIX = frozenset({"ai-model-server", "ai-workflow-builder", "vector-database"})


def _product_check(problem: str):
    """The retest of a finding opened by a sign: is that product still answering?

    A page that no longer says its name proves nothing (it may only hide it), so the check answers
    "still there", "asks for a login first" or nothing at all."""

    def check(guard, ip, port, hostname=""):
        try:
            response = http_request(
                guard, ip, port, hostname=hostname, level=Level.NON_INTRUSIVE, action="http-product"
            )
        except (OSError, ssl.SSLError):
            return None
        if response.status in (401, 403) and problem in LOGIN_IS_THE_FIX:
            return Outcome(False, "It asks for a login before anything else.")
        found = _recognise(response)
        if found and found[0].problem == problem:
            return Outcome(True, f"{found[0].product.label} still answers.", protocol=problem)
        for sign in signs.on_port(port):
            if sign.problem == problem and ask_product(guard, ip, port, sign, hostname).confirmed:
                return Outcome(True, f"{sign.product.label} still answers.", protocol=problem)
        return None

    return check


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
FILE_CHECKS = tuple((item, _file_check(item)) for item in files.FILES)
CHECKS_BY_FINGERPRINT = {
    "directory-listing": (check_directory_listing,),
    "published-secrets": tuple(c for i, c in FILE_CHECKS if i.problem == files.SECRETS),
    "published-debug-page": tuple(c for i, c in FILE_CHECKS if i.problem == files.DEBUG),
    "elasticsearch": (check_elasticsearch_open,),
    "docker-engine-api": (check_docker_api_open,),
    "redis": (check_redis_open,),
    "kubernetes-control": (check_kubernetes,),
    "open-container-registry": (check_registry_open,),
    "mcp-server": (check_mcp_open,),
    "ai-model-server": (_product_check("ai-model-server"),),
    "ai-workflow-builder": (_product_check("ai-workflow-builder"),),
    "vector-database": (_product_check("vector-database"),),
    "build-server": (_product_check("build-server"),),
    "managed-file-transfer": (_product_check("managed-file-transfer"),),
    "exposed-business-server": (_product_check("business-server"),),
}
WEB_CHECKS = (check_directory_listing, *(check for _, check in FILE_CHECKS))
# Services that share their port with ordinary web sites, asked only on their usual ports.
PORT_CHECKS = {
    443: (check_mcp_open, check_registry_open),
    3000: (check_mcp_open,),
    5000: (check_registry_open,),
    8000: (check_mcp_open,),
    8080: (check_mcp_open,),
    8443: (check_registry_open,),
}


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
