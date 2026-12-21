"""Products recognised on the owner's own addresses: AI services, build servers, file transfer.

What matters most is what is *not* sent: only GET requests, no prompt, no tool, no login."""

import pytest

from inventory.models import Asset
from remediation.models import Finding
from tests.test_validation import (  # noqa: F401  (fixtures)
    FakeSocket,
    _service,
    http,
    network,
    org_setup,
    sign,
)
from validation import engine, probes
from validation.models import Level, TestRun

pytestmark = pytest.mark.django_db
IP = "192.0.2.10"
NO_WAIT = {"sleep": lambda _: None}


class WebServer:
    """Answers by path and remembers every request."""

    def __init__(self, pages):
        self.pages, self.requests = pages, []

    def __call__(self):
        server = self

        class Socket(FakeSocket):
            def sendall(self, data):
                server.requests.append(data)
                path = data.split()[1].decode()
                self.reply = server.pages.get(path, http(status=404))

        return Socket()


def run_level(scope, admin, level):
    sign(scope, admin, level, max_probes_per_minute=600)
    return engine.execute_run(engine.start_run(scope, user=admin), **NO_WAIT)


OLLAMA = {
    "/": http(body=b"Ollama is running"),
    "/api/version": http(body=b'{"version":"0.5.7"}'),
    "/api/tags": http(body=b'{"models":[{"name":"acme-payroll-assistant:latest"}]}'),
}


def test_an_open_model_server_is_found_without_a_prompt(org_setup, network):  # noqa: F811
    admin, org, scope, _ = org_setup
    _service(org, scope, IP, 11434)
    server = network[0][(IP, 11434)] = WebServer(OLLAMA)
    run = run_level(scope, admin, Level.NON_INTRUSIVE)
    assert run.status == TestRun.Status.COMPLETED, run.summary

    asset = Asset.objects.get(organization=org, ip=IP, port=11434)
    assert (asset.vendor, asset.product, asset.version) == ("Ollama", "Ollama", "0.5.7")
    assert Finding.objects.filter(asset=asset, fingerprint_id="ai-model-server").exists()
    banners = " ".join(asset.observations.values_list("banner_excerpt", flat=True))
    assert "answers without a login" in banners
    assert "payroll" not in banners  # the owner's names are read and dropped
    sent = b"".join(server.requests)
    assert all(request.startswith(b"GET ") for request in server.requests)
    assert b"generate" not in sent
    assert b"Authorization" not in sent


def test_level_1_sends_one_request(org_setup, network):  # noqa: F811
    admin, org, scope, _ = org_setup
    _service(org, scope, IP, 11434)
    server = network[0][(IP, 11434)] = WebServer(OLLAMA)
    run_level(scope, admin, Level.SAFE_ACTIVE)
    paths = [r.split()[1] for r in server.requests]
    assert paths == [b"/"]
    assert Finding.objects.filter(fingerprint_id="ai-model-server").exists()


def test_a_version_ties_the_right_flaws_to_a_build_server(org_setup, network):  # noqa: F811
    from tests.test_products import _kev
    from vulns import context
    from vulns.sync import sync_kev

    context.load_snapshot()
    sync_kev(fetch=lambda url: _kev(("CVE-2024-27198", "JetBrains", "TeamCity")))
    admin, org, scope, _ = org_setup
    _service(org, scope, IP, 8111)
    login = b"<title>Log in to TeamCity</title><span>Version</span> 2023.11.3 (build 147512)"
    network[0][(IP, 8111)] = WebServer(
        {
            "/": http(status=401, headers=b"TeamCity-Node-Id: MAIN_SERVER\r\n"),
            "/login.html": http(body=login),
        }
    )
    run_level(scope, admin, Level.NON_INTRUSIVE)
    finding = Finding.objects.get(fingerprint_id="build-server")
    assert finding.asset.version == "2023.11.3"
    assert finding.cves[0]["id"] == "CVE-2024-27198"
    assert finding.cves[0]["version"] == "affected"
    assert finding.decision["inputs"]["exploitation"] == "active"

    # The same server once updated: the flaw is out, and the page says how many were left out.
    asset = finding.asset
    asset.version = "2023.11.5"
    asset.save()
    from remediation.services import reprioritize

    reprioritize()
    finding.refresh_from_db()
    assert finding.cves == []
    assert finding.decision["kev"]["fixed"] == 1
    # And with no version, it is possible: said, but not taken as proof.
    asset.version = ""
    asset.save()
    reprioritize()
    finding.refresh_from_db()
    assert finding.cves[0]["version"] == "unknown"
    assert not finding.cves[0]["active"]
    assert finding.decision["inputs"]["exploitation"] == "public"
    assert "could not tell its version" in finding.decision["reasons"][0]


@pytest.mark.parametrize(
    ("pages", "issue"),
    [
        ({"/sse": http(body=b"event: endpoint\ndata: /messages?id=1\n\n")}, True),
        ({"/mcp": http(status=406, body=b'{"jsonrpc":"2.0","error":{"code":-32000}}')}, True),
        ({"/mcp": http(status=401, body=b'{"jsonrpc":"2.0"}')}, False),
        ({}, False),
    ],
)
def test_mcp_servers_are_recognised_by_their_refusal(org_setup, network, pages, issue):  # noqa: F811
    admin, org, scope, _ = org_setup
    _service(org, scope, IP, 8000)
    server = network[0][(IP, 8000)] = WebServer({"/": http(body=b"hello"), **pages})
    run_level(scope, admin, Level.NON_INTRUSIVE)
    assert Finding.objects.filter(fingerprint_id="mcp-server").exists() is issue
    assert b"tools/" not in b"".join(server.requests)


@pytest.mark.parametrize(("status", "issue"), [(200, True), (401, False)])
def test_registries_that_ask_for_a_login_are_fine(org_setup, network, status, issue):  # noqa: F811
    admin, org, scope, _ = org_setup
    _service(org, scope, IP, 5000)
    network[0][(IP, 5000)] = WebServer({"/v2/": http(status=status, body=b"{}")})
    run_level(scope, admin, Level.NON_INTRUSIVE)
    assert Finding.objects.filter(fingerprint_id="open-container-registry").exists() is issue


def test_retest_of_a_product_needs_proof(org_setup, network):  # noqa: F811
    admin, org, scope, _ = org_setup
    _service(org, scope, IP, 11434)
    network[0][(IP, 11434)] = WebServer(OLLAMA)
    run_level(scope, admin, Level.NON_INTRUSIVE)
    finding = Finding.objects.get(fingerprint_id="ai-model-server")

    def retest():
        return engine.retest(finding, user=admin)[1]

    assert retest() is engine.RetestResult.PRESENT
    # A page that hides its name proves nothing.
    network[0][(IP, 11434)] = WebServer({"/": http(body=b"nothing to see")})
    assert retest() is engine.RetestResult.INCONCLUSIVE
    network[0][(IP, 11434)] = WebServer({"/": http(status=401)})
    assert retest() is engine.RetestResult.FIXED


def test_a_stream_that_stays_open_is_read_once():
    """An event stream never ends: what it said before the pause is the answer."""

    class Stream(FakeSocket):
        def recv(self, n):
            if not self.reply:
                raise TimeoutError
            return super().recv(n)

    class Guard:
        def authorize(self, *args, **kwargs):
            return None

        def connect(self, grant):
            return Stream(http(body=b"event: endpoint\n"))

        def record(self, *args, **kwargs):
            pass

    assert probes.http_request(Guard(), IP, 8000, path="/sse").body == b"event: endpoint\n"
