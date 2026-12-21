"""The remediation assistant (ADR 0013): sources, redaction, checks, providers and pages.

No test reaches a model: the hosted provider answers from recordings through a fake transport,
and the local one is a small Ollama look-alike on 127.0.0.1.
"""

import json
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
import urllib3
from django.urls import reverse
from django.utils import timezone

from assistant import checks, context, providers, recordings, redaction, services, training
from assistant.models import AssistantSettings, Draft, Provider
from core import netsafe
from core.models import AuditEvent
from inventory.importers import Row
from inventory.services import run_import
from orgs.models import Membership
from remediation.models import Finding
from scopes.models import Scope
from tests.test_inventory_import import verified_scope

pytestmark = pytest.mark.django_db
T1 = datetime(2026, 11, 1, 6, 0, tzinfo=UTC)
ADMIN, ANALYST, VIEWER = (
    Membership.Role.ADMIN,
    Membership.Role.ANALYST,
    Membership.Role.VIEWER,
)
HOSTED_URL = "https://api.example.net/v1/messages"


@pytest.fixture
def redis(member):
    """A Redis store on a port other than its usual one, and its finding."""

    def _make(role=ADMIN, enabled=True, provider=Provider.OFFLINE):
        user, org, _ = member(role=role, name="Harbor Freight Works")
        verified_scope(org, "192.0.2.0/24")
        verified_scope(org, "example.com", kind=Scope.Kind.DOMAIN)
        run_import(
            org,
            [
                Row(
                    ip="192.0.2.10",
                    port=6380,
                    protocol="redis",
                    product="redis",
                    version="7.0.11",
                    hostname="cache.example.com",
                    observed_at=T1,
                )
            ],
            source="inventory",
        )
        if enabled:
            AssistantSettings.objects.create(organization=org, enabled=True, provider=provider)
        return user, org, Finding.objects.get(organization=org)

    return _make


@pytest.fixture
def hosted(settings, monkeypatch):
    """The hosted provider, configured, answering from a recording through a fake transport."""
    settings.ANTHROPIC_API_KEY = "test-key-not-real"
    settings.ASSISTANT_HOSTED_URL = HOSTED_URL
    settings.ASSISTANT_HOSTED_MODEL = "example-model-1"
    settings.ASSISTANT_HOSTED_HEADERS = '{"example-version": "2026-01-01"}'
    state = SimpleNamespace(calls=[], status=200, body=recordings.load("hosted/good"), error=None)

    def fake(method, hostname, path, *, body=None, headers=None, max_bytes=0, timeout=0):
        state.calls.append(
            {
                "method": method,
                "host": hostname,
                "path": path,
                "headers": headers,
                "payload": json.loads(body),
                "timeout": timeout,
            }
        )
        if state.error:
            raise state.error
        return netsafe.FetchResult(
            status=state.status,
            body=state.body,
            truncated=len(state.body) > max_bytes,
            address="203.0.113.5",
        )

    monkeypatch.setattr(netsafe, "https_request", fake)
    return state


@pytest.fixture
def ollama(settings):
    """A small Ollama look-alike on 127.0.0.1, answering from recordings."""
    state = SimpleNamespace(
        tags=recordings.load("local/tags"),
        chat=recordings.load("local/chat"),
        status=200,
        requests=[],
    )

    class Handler(BaseHTTPRequestHandler):
        def _send(self, body):
            self.send_response(state.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._send(state.tags if self.path == "/api/tags" else b"{}")

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            state.requests.append({"path": self.path, "body": json.loads(self.rfile.read(length))})
            self._send(state.chat)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    settings.ASSISTANT_OLLAMA_URL = f"http://127.0.0.1:{server.server_address[1]}"
    settings.ASSISTANT_OLLAMA_MODEL = "example-local"
    providers._local_cache.update(at=0.0, url="", names=None)
    yield state
    server.shutdown()
    server.server_close()
    providers._local_cache.update(at=0.0, url="", names=None)


def detail_url(org, finding):
    return reverse("remediation:detail", args=[org.slug, finding.pk])


# --- Sources ---------------------------------------------------------------------------------


def test_sources_hold_the_knowledge_entry_what_was_detected_and_the_priority(redis):
    _, _, finding = redis()
    built = context.build(finding)
    kinds = [(source.id, source.kind) for source in built.sources]
    assert kinds == [
        ("S1", "knowledge"),
        ("S2", "detected"),
        ("S3", "step"),
        ("S4", "step"),
        ("S5", "step"),
        ("S6", "priority"),
        ("S7", "chain"),
    ]
    by_id = built.by_id()
    assert by_id["S1"].location == "knowledge/fingerprints/data-stores/redis.yaml, summary"
    assert "Version: 7.0.11." in by_id["S2"].text
    assert "this one answers on TCP 6380" in by_id["S2"].text
    assert by_id["S3"].title == "Step 1: Stop exposing the store to the internet"
    assert built.primary == "S3"
    assert f"Priority {built.priority_label}, score {finding.score} of 7." in by_id["S6"].text
    assert "Exposure: Open to the internet (1 of 1 points)." in by_id["S6"].text
    assert built.references[0]["url"].startswith("https://redis.io/")
    assert built.basis == {
        "fingerprint_id": "redis",
        "priority": finding.priority,
        "score": finding.score,
        "rule": finding.decision["rule"],
    }


def test_weaknesses_and_chains_become_sources():
    built = context.compose(
        title="VPN gateway",
        priority="immediate",
        score=7,
        entry=None,
        steps=[("Patch it", "Install the fixed release.")],
        asset=context.Detected(endpoint="192.0.2.10:443/tcp", address="192.0.2.10", port=443),
        decision={
            "rule": "Actively exploited.",
            "base_priority": "urgent",
            "combinations": [
                {
                    "rule": "r1",
                    "name": "Panel and flaw",
                    "explanation": "Both.",
                    "raised": True,
                    "from": "urgent",
                    "to": "immediate",
                },
                {
                    "rule": "r2",
                    "name": "Forgotten",
                    "explanation": "Nobody listed it",
                    "raised": False,
                    "from": "immediate",
                    "to": "immediate",
                },
            ],
        },
        change={"text": "A new host appeared.", "detected_at": "2026-12-01T00:00:00+00:00"},
        cves=[
            {"id": "CVE-2024-21762", "kev": True, "kev_due": "2024-02-16", "epss": 0.9},
            {"id": "CVE-2023-0001", "kev": False, "epss": None},
        ],
        kev_actions={"CVE-2024-21762": "Apply mitigations per vendor instructions"},
    )
    kinds = [source.kind for source in built.sources]
    assert kinds == ["detected", "change", "step", "priority", "weaknesses", "chain", "chain"]
    by_id = built.by_id()
    assert by_id[built.change].location == "Surface monitoring, 2026-12-01"
    weaknesses = by_id[built.weaknesses].text
    assert "CVE-2024-21762 (listed in CISA's KEV catalogue" in weaknesses
    assert "Required action for CVE-2024-21762 (CISA): Apply mitigations" in weaknesses
    assert "CVE-2023-0001 (not in CISA's KEV catalogue)." in weaknesses
    assert "a chain of problems raised it to Immediate" in by_id[built.priority_source].text
    assert by_id[built.chains[0]].text == "Both. It raises Urgent to Immediate."
    assert by_id[built.chains[1]].text == "Nobody listed it. The finding is already Immediate."
    assert built.facts["kev"] == ["CVE-2024-21762"]
    assert context.entry_location(None) == "knowledge base"


# --- Redaction -------------------------------------------------------------------------------


def test_redaction_hides_addresses_names_and_the_organization():
    redactor = redaction.Redactor(
        organization_name="Harbor Freight Works",
        names=["cache.internal.example", "192.0.2.10", "192.0.2.10:6380/tcp", "ab"],
        domains=["example.com"],
    )
    text = (
        "Harbor Freight Works runs Redis 7.0.11 at 192.0.2.10 and [2001:db8::5]:6379, "
        "named cache.internal.example and db.example.com, in 198.51.100.0/24. Write to "
        "ops@example.com. Not ours: redis.io, example.org, version 10.0.19041.1. "
        "Again 192.0.2.10 and harbor freight works."
    )
    hidden = redactor.redact(text)
    for value in (
        "Harbor Freight",
        "192.0.2.10",
        "2001:db8::5",
        "cache.internal",
        "db.example",
        "198.51.100.0",
        "ops@",
    ):
        assert value not in hidden, value
    assert hidden.startswith(
        "[ORGANIZATION] runs Redis 7.0.11 at [ADDRESS-1] and [[ADDRESS-2]]:6379, named "
        "[NAME-1] and [NAME-2], in [ADDRESS-3]/24. Write to [EMAIL-1]."
    )
    assert "redis.io, example.org, version 10.0.19041.1" in hidden
    assert hidden.count("[ADDRESS-1]") == 2  # the same value, the same placeholder
    assert "[ADDRESS-3]/24" in hidden
    assert "[EMAIL-1]" in hidden
    assert hidden.endswith("[ORGANIZATION].")
    assert redactor.count == 9  # occurrences; the email's domain is part of the email
    assert redaction.restore(hidden, redactor.replacements).replace(
        "harbor freight works", "Harbor Freight Works"
    ) == text.replace("harbor freight works", "Harbor Freight Works")
    assert redaction.restore("Keep [NAME-9] and [OTHER]", redactor.replacements) == (
        "Keep [NAME-9] and [OTHER]"
    )
    assert redaction.restore("", {}) == ""


def test_redaction_of_a_finding_knows_its_scopes_asset_and_change(redis):
    _, _org, finding = redis()
    finding.change = {"subject": "mail.example.com", "before": ["ns1.provider.example"]}
    redactor = redaction.for_finding(finding)
    hidden = redactor.redact(
        "cache.example.com, mail.example.com and ns1.provider.example; Harbor Freight Works."
    )
    assert hidden == "[NAME-1], [NAME-2] and [NAME-3]; [ORGANIZATION]."


# --- Checks ----------------------------------------------------------------------------------


SOURCES = [
    {"id": "S1", "text": "Bind to private interfaces and close TCP 6379 at the firewall."},
    {"id": "S2", "text": "Rename commands such as `rename-command FLUSHALL` in redis.conf."},
    {"id": "S3", "text": "CVE-2024-0001 is listed. See https://vendor.example/advisory."},
]


def answer(**parts):
    base = {
        "summary": [{"text": "It is exposed.", "sources": ["S1"]}],
        "why": [{"text": "It is open.", "sources": ["S3"]}],
        "steps": [
            {"text": "Close TCP 6379 at the firewall.", "sources": ["S1"]},
            {"text": "Use `rename-command FLUSHALL`.", "sources": ["S2"]},
        ],
    }
    base.update(parts)
    return base


def failed(result):
    return {check.id: check.detail for check in result if not check.passed}


def test_a_grounded_answer_passes_every_check():
    result = checks.run(answer(), sources=SOURCES, steps=["S1", "S2"])
    assert checks.passed(result), failed(result)
    assert [check.id for check in result] == ["shape", "citations", "fix", "commands", "facts"]


@pytest.mark.parametrize(
    ("parts", "check", "detail"),
    [
        ({"summary": []}, "shape", "Nothing explains"),
        ({"why": "nope"}, "shape", '"why" is missing'),
        ({"steps": []}, "shape", "There are no steps"),
        ({"steps": [{"text": "x", "sources": ["S1"]}] * 13}, "shape", "13 steps"),
        ({"why": [{"text": "x", "sources": ["S1"]}] * 9}, "shape", '"why" has 9 items'),
        ({"why": [{"text": "", "sources": ["S1"]}]}, "shape", "is empty"),
        ({"why": [{"text": "x" * 701, "sources": ["S1"]}]}, "shape", "longer than 700"),
        ({"why": [{"sources": ["S1"]}, {"text": "ok", "sources": ["S1"]}]}, "shape", "no text"),
        ({"why": [{"text": "Open.", "sources": []}]}, "citations", "cite no source: 1"),
        ({"why": [{"text": "Open.", "sources": "S1"}]}, "citations", "cite no source"),
        ({"why": [{"text": "Open.", "sources": ["S9"]}]}, "citations", "Unknown sources: S9"),
        ({"steps": [{"text": "Do it.", "sources": ["S3"]}]}, "fix", "No step rests on"),
        ({"steps": [{"text": "Do it.", "sources": ["S2"]}]}, "fix", "primary fix (S1"),
        (
            {"steps": [{"text": "Run sudo ufw deny 6379.", "sources": ["S1"]}]},
            "commands",
            "sudo",
        ),
        (
            {"steps": [{"text": "Use `CONFIG SET protected-mode yes`.", "sources": ["S1"]}]},
            "commands",
            "CONFIG SET protected-mode yes",
        ),
        (
            {"steps": [{"text": "Edit /etc/redis/redis.conf.", "sources": ["S1"]}]},
            "commands",
            "/etc/redis/redis.conf",
        ),
        (
            {"steps": [{"text": "Start it with --protected-mode yes.", "sources": ["S1"]}]},
            "commands",
            "--protected-mode",
        ),
        (
            {"steps": [{"text": "Check with redis-cli ping | grep PONG.", "sources": ["S1"]}]},
            "commands",
            "redis-cli ping",
        ),
        (
            {"why": [{"text": "CVE-2099-12345 applies.", "sources": ["S3"]}]},
            "facts",
            "CVE-2099-12345",
        ),
        (
            {"why": [{"text": "Read https://other.example/x.", "sources": ["S3"]}]},
            "facts",
            "https://other.example/x",
        ),
    ],
)
def test_each_check_catches_its_problem(parts, check, detail):
    result = failed(checks.run(answer(**parts), sources=SOURCES, steps=["S1", "S2"]))
    assert check in result
    assert detail in result[check]


def test_commands_and_facts_that_appear_in_a_source_pass():
    parts = {
        "why": [
            {"text": "CVE-2024-0001 applies: https://vendor.example/advisory.", "sources": ["S3"]}
        ],
        "steps": [{"text": "Close TCP 6379. Use `rename-command FLUSHALL`.", "sources": ["S1"]}],
    }
    assert checks.passed(checks.run(answer(**parts), sources=SOURCES, steps=["S1"]))


def test_prose_is_not_mistaken_for_commands():
    prose = (
        "Use multi-factor authentication, e-mail alerts and a well-known, pre-shared key. "
        "Keep [ADDRESS-1] off the internet; Docker and Redis need care - always."
    )
    assert checks.command_like(prose) == []
    assert checks.command_like("$ redis-cli") == ["$ redis-cli"]
    assert checks.command_like(r"Open C:\Windows\System32 now") == ["C:\\Windows\\System32"]
    assert checks.command_like("It reports docker 20.10.7 and mysql 8.0.") == []


@pytest.mark.parametrize(
    ("text", "check"),
    [
        ("Run pip install evil to fix it.", "commands"),
        ("Then npm install --save redis-hardener.", "commands"),
        ("Pull it with docker run attacker/fixer.", "commands"),
        ("Use `pip install vendor-tool-pro`.", "commands"),
        ("Download the patch from fixes.example-updates.com/redis.", "facts"),
        ("Read more at evil.sh.", "facts"),
        ("See https://vendor.example/advis for details.", "facts"),
    ],
)
def test_lookalike_commands_and_bare_addresses_are_caught(text, check):
    """Each one shares its beginning with a source, or hides behind a missing https://."""
    sources = [
        *SOURCES,
        {"id": "S9", "text": "pip install vendor-tool. https://vendor.example/advisory. redis"},
    ]
    parts = {"steps": [{"text": text, "sources": ["S1"]}]}
    assert check in failed(checks.run(answer(**parts), sources=sources, steps=["S1"]))


def test_whole_commands_and_hosts_from_a_source_pass():
    sources = [
        *SOURCES,
        {"id": "S9", "text": "Run pip install vendor-tool. See https://docs.vendor.com/a/b."},
    ]
    text = (
        "Run pip install vendor-tool, as docs.vendor.com explains at https://docs.vendor.com/a/b."
    )
    parts = {"steps": [{"text": text, "sources": ["S1", "S9"]}]}
    assert checks.passed(checks.run(answer(**parts), sources=sources, steps=["S1"]))


def test_a_non_object_answer_and_an_entry_without_steps():
    result = failed(checks.run(["not", "an", "object"], sources=SOURCES, steps=[]))
    assert "The answer is not an object." in result["shape"]
    assert "fix" not in result  # an entry without steps has nothing to follow


# --- Offline provider ------------------------------------------------------------------------


def test_the_offline_provider_writes_from_the_sources_with_the_detected_port(redis):
    _, _, finding = redis()
    built = context.build(finding)
    written = providers.offline(built)
    assert written["summary"][0] == {
        "text": "Found: Redis or Valkey key-value store at 192.0.2.10, TCP port 6380. The service "
        "identifies itself as redis 7.0.11.",
        "sources": ["S2"],
    }
    assert written["steps"][0]["sources"] == ["S3", "S2"]
    assert written["steps"][0]["text"].endswith("Here the service answers on TCP 6380.")
    assert [step["sources"] for step in written["steps"][1:]] == [["S4"], ["S5"]]
    assert written["why"][0]["text"].startswith(f"It is {built.priority_label} (score ")
    result = checks.run(written, sources=[s.as_dict() for s in built.sources], steps=built.steps)
    assert checks.passed(result), failed(result)
    assert providers.offline(context.build(finding)) == written  # deterministic


def test_the_product_is_named_only_when_it_says_more_than_the_title(redis):
    _, _, finding = redis()
    finding.asset.version = ""
    finding.asset.save()
    assert providers.offline(context.build(finding))["summary"][0]["text"] == (
        "Found: Redis or Valkey key-value store at 192.0.2.10, TCP port 6380."
    )
    finding.asset.product = "keydb"
    finding.asset.save()
    assert providers.offline(context.build(finding))["summary"][0]["text"].endswith(
        "TCP port 6380. The service identifies itself as keydb."
    )


def test_the_offline_provider_puts_exploited_weaknesses_first():
    built = context.compose(
        title="VPN gateway",
        priority="immediate",
        score=7,
        entry=None,
        steps=[("Patch it", "Install the fixed release.")],
        asset=context.Detected(endpoint="vpn.example.com", kind="domain"),
        decision={"rule": "Actively exploited."},
        cves=[{"id": "CVE-2024-21762", "kev": True}, {"id": "CVE-2023-27997", "kev": True}],
        kev_actions={"CVE-2024-21762": "Apply mitigations per vendor instructions."},
    )
    written = providers.offline(built)
    assert written["summary"][0]["text"] == "Found: VPN gateway on vpn.example.com."
    first = written["steps"][0]
    assert first["text"].startswith(
        "First, apply the vendor's fix for CVE-2024-21762, CVE-2023-27997: attackers already "
        "use them. Required action for CVE-2024-21762 (CISA): Apply mitigations"
    )
    assert first["sources"] == [built.weaknesses]
    assert checks.passed(
        checks.run(written, sources=[s.as_dict() for s in built.sources], steps=built.steps)
    )


# --- Hosted provider -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("values", "detail"),
    [
        ({}, "set ANTHROPIC_API_KEY, ASSISTANT_HOSTED_URL, ASSISTANT_HOSTED_MODEL"),
        ({"ANTHROPIC_API_KEY": "k"}, "set ASSISTANT_HOSTED_URL, ASSISTANT_HOSTED_MODEL"),
        (
            {
                "ANTHROPIC_API_KEY": "k",
                "ASSISTANT_HOSTED_MODEL": "m",
                "ASSISTANT_HOSTED_URL": "http://api.example.net/v1",
            },
            "must be an https:// address",
        ),
        (
            {
                "ANTHROPIC_API_KEY": "k",
                "ASSISTANT_HOSTED_MODEL": "m",
                "ASSISTANT_HOSTED_URL": "https://203.0.113.5/v1",
            },
            "must be an https:// address",
        ),
        (
            {
                "ANTHROPIC_API_KEY": "k",
                "ASSISTANT_HOSTED_MODEL": "m",
                "ASSISTANT_HOSTED_URL": HOSTED_URL,
                "ASSISTANT_HOSTED_HEADERS": "[1]",
            },
            "must be a JSON object",
        ),
        (
            {
                "ANTHROPIC_API_KEY": "k",
                "ASSISTANT_HOSTED_MODEL": "m",
                "ASSISTANT_HOSTED_URL": HOSTED_URL,
                "ASSISTANT_HOSTED_HEADERS": "{oops",
            },
            "must be a JSON object",
        ),
        (
            {
                "ANTHROPIC_API_KEY": "k",
                "ASSISTANT_HOSTED_MODEL": "m",
                "ASSISTANT_HOSTED_URL": HOSTED_URL,
                "ASSISTANT_HOSTED_HEADERS": '{"a header": "1"}',
            },
            "must be a JSON object",
        ),
        (
            {
                "ANTHROPIC_API_KEY": "first line\nsecond line",
                "ASSISTANT_HOSTED_MODEL": "m",
                "ASSISTANT_HOSTED_URL": HOSTED_URL,
            },
            "must be a single line",
        ),
    ],
)
def test_the_hosted_provider_is_off_until_fully_configured(settings, values, detail):
    for name in (
        "ANTHROPIC_API_KEY",
        "ASSISTANT_HOSTED_URL",
        "ASSISTANT_HOSTED_MODEL",
        "ASSISTANT_HOSTED_HEADERS",
    ):
        setattr(settings, name, values.get(name, ""))
    state = providers.availability()[Provider.HOSTED]
    assert not state.available
    assert detail in state.detail
    assert providers.hosted_hosts() == set()
    with pytest.raises(providers.ProviderError, match="Off"):
        providers.hosted("system", "user")


def test_the_hosted_request_carries_the_schema_and_only_configured_headers(hosted):
    state = providers.availability()[Provider.HOSTED]
    assert state.available
    assert state.external
    assert state.destination == "api.example.net"
    answer_, model = providers.hosted("the rules", "the sources")
    assert model == "example-model-1"
    assert answer_["steps"][0]["sources"] == ["S3", "S2"]
    call = hosted.calls[0]
    assert (call["method"], call["host"], call["path"]) == (
        "POST",
        "api.example.net",
        "/v1/messages",
    )
    assert call["headers"]["x-api-key"] == "test-key-not-real"
    assert call["headers"]["example-version"] == "2026-01-01"
    assert call["headers"]["Content-Type"] == "application/json"
    payload = call["payload"]
    assert payload["model"] == "example-model-1"
    assert payload["max_tokens"] == 16000  # a backstop: hidden reasoning counts toward it
    assert payload["system"] == "the rules"
    assert payload["messages"] == [{"role": "user", "content": "the sources"}]
    assert payload["output_config"]["format"] == {"type": "json_schema", "schema": providers.SCHEMA}
    assert call["timeout"] == providers.TIMEOUT


@pytest.mark.parametrize(
    ("status", "body", "message"),
    [
        (
            429,
            b'{"type": "error", "error": {"type": "rate_limit_error"}}',
            "HTTP 429 (rate_limit_error)",
        ),
        (500, b"<html>", "HTTP 500."),
        (401, b'{"error": {"type": "Bad Type!"}}', "HTTP 401."),
        (200, b"not json", "was not JSON"),
        (200, b"[1, 2]", "was not JSON"),
        (200, recordings.load("hosted/refusal"), "declined to answer"),
        (200, recordings.load("hosted/cut-short"), "cut short"),
        (200, b'{"content": [{"type": "text", "text": "plain words"}]}', "not the expected JSON"),
        (200, b'{"content": [{"type": "text", "text": "[1]"}]}', "not the expected JSON"),
    ],
)
def test_hosted_failures_become_reasons_without_secrets(hosted, status, body, message):
    hosted.status, hosted.body = status, body
    with pytest.raises(
        providers.ProviderError, match=message.replace("(", r"\(").replace(")", r"\)")
    ) as raised:
        providers.hosted("system", "user")
    assert "test-key-not-real" not in str(raised.value)


def test_hosted_transport_errors_and_oversized_answers(hosted, settings):
    hosted.error = netsafe.FetchError(
        "Request to api.example.net failed: x-api-key=test-key-not-real"
    )
    with pytest.raises(
        providers.ProviderError, match=r"could not be reached \(FetchError\)"
    ) as raised:
        providers.hosted("system", "user")
    assert "test-key-not-real" not in str(raised.value)
    hosted.error = None
    hosted.body = b" " * (providers.MAX_ANSWER_BYTES + 1)
    with pytest.raises(providers.ProviderError, match="larger than 1 MB"):
        providers.hosted("system", "user")


def test_a_slow_model_fails_with_a_clear_reason(hosted, ollama, monkeypatch):
    try:
        raise netsafe.FetchError("Request to api.example.net failed.") from (
            urllib3.exceptions.ReadTimeoutError(None, "/v1/messages", "Read timed out.")
        )
    except netsafe.FetchError as exc:
        hosted.error = exc
    with pytest.raises(providers.ProviderError, match="did not finish its answer within 120 sec"):
        providers.hosted("system", "user")

    assert providers.local_models()  # the recorded list, kept for a minute

    class SlowPool:
        def __init__(self, **kwargs):
            pass

        def urlopen(self, *args, **kwargs):
            raise urllib3.exceptions.ReadTimeoutError(None, "/api/chat", "Read timed out.")

        def close(self):
            pass

    monkeypatch.setattr(providers.urllib3, "HTTPConnectionPool", SlowPool)
    with pytest.raises(
        providers.ProviderError, match="Ollama did not finish its answer within 120"
    ):
        providers.local("system", "user")


def test_a_fenced_json_answer_is_accepted():
    assert providers.parse_json_text('```json\n{"summary": []}\n```') == {"summary": []}


def test_outside_apis_reach_only_the_hosts_their_connector_registered(hosted, settings):
    with pytest.raises(netsafe.UnsafeDestinationError, match="not an endpoint"):
        netsafe.post_json("assistant", "https://elsewhere.example.org/v1", {})
    with pytest.raises(netsafe.UnsafeDestinationError, match="not an endpoint"):
        netsafe.post_json("unknown-connector", HOSTED_URL, {})
    netsafe.post_json("assistant", HOSTED_URL, {"a": 1})
    assert hosted.calls[-1]["payload"] == {"a": 1}
    settings.ANTHROPIC_API_KEY = ""  # not configured: its host is no longer allowed
    with pytest.raises(netsafe.UnsafeDestinationError, match="not an endpoint"):
        netsafe.post_json("assistant", HOSTED_URL, {})


@pytest.mark.parametrize(
    "url",
    [
        "http://api.example.net/v1",
        "https://api.example.net:8443/v1",
        "https://user:secret@api.example.net/v1",
        "https://api.example.net/v1#part",
        "https://[2001:db8::1]/v1",
        "https://api.example.net:99999/v1",
        "ftp://api.example.net/",
    ],
)
def test_only_plain_https_addresses_with_a_host_name_are_accepted(url):
    with pytest.raises(netsafe.UnsafeDestinationError):
        netsafe.split_https_url(url)


def test_https_urls_keep_their_path_and_query():
    assert netsafe.split_https_url("https://API.Example.net.:443/v1/m?beta=1") == (
        "api.example.net",
        "/v1/m?beta=1",
    )
    assert netsafe.split_https_url("https://api.example.net") == ("api.example.net", "/")


# --- Local provider (Ollama on this computer) -------------------------------------------------


def test_the_local_provider_talks_to_ollama_on_this_computer(ollama):
    state = providers.availability()[Provider.LOCAL]
    assert state.available
    assert not state.external
    assert state.detail == "example-local on this computer"
    answer_, model = providers.local("the rules", "the sources")
    assert model == "example-local"
    assert answer_["steps"][0]["sources"] == ["S3", "S2"]
    request = ollama.requests[0]
    assert request["path"] == "/api/chat"
    assert request["body"]["stream"] is False
    assert request["body"]["format"] == providers.SCHEMA
    assert request["body"]["options"] == {"temperature": 0, "num_predict": 16000}
    assert request["body"]["messages"] == [
        {"role": "system", "content": "the rules"},
        {"role": "user", "content": "the sources"},
    ]


def test_the_local_provider_reports_why_it_is_off(ollama, settings):
    settings.ASSISTANT_OLLAMA_MODEL = "another-model:7b"
    providers._local_cache.update(at=0.0, url="")
    state = providers.availability()[Provider.LOCAL]
    assert not state.available
    assert "does not list another-model:7b" in state.detail
    ollama.status = 500
    providers._local_cache.update(at=0.0, url="")
    assert "no Ollama server answered" in providers.availability()[Provider.LOCAL].detail
    settings.ASSISTANT_OLLAMA_MODEL = ""
    assert "set ASSISTANT_OLLAMA_MODEL" in providers.availability()[Provider.LOCAL].detail


def test_the_model_list_is_asked_at_most_once_a_minute(ollama):
    assert providers.local_models(now=1000.0) == ["example-local:latest"]
    ollama.tags = b'{"models": []}'
    assert providers.local_models(now=1030.0) == ["example-local:latest"]
    assert providers.local_models(now=1061.0) == []


@pytest.mark.parametrize(
    ("chat", "status", "message"),
    [
        (b'{"done_reason": "length", "message": {"content": "{"}}', 200, "cut short"),
        (b"{}", 500, "HTTP 500"),
        (b"oops", 200, "was not JSON"),
        (b"[]", 200, "was not JSON"),
        (b'{"message": "text"}', 200, "not the expected JSON"),
    ],
)
def test_local_failures_become_reasons(ollama, chat, status, message):
    ollama.chat, ollama.status = chat, status
    with pytest.raises(providers.ProviderError, match=message):
        providers.local("system", "user")


@pytest.mark.parametrize(
    "url",
    [
        "http://192.0.2.10:11434",
        "https://127.0.0.1:11434",
        "http://ollama.example.com",
        "http://[::1",
    ],
)
def test_ollama_must_be_on_this_computer(settings, url):
    settings.ASSISTANT_OLLAMA_URL = url
    settings.ASSISTANT_OLLAMA_MODEL = "example-local"
    with pytest.raises(providers.ProviderError):
        providers.local_target()
    assert not providers.availability()[Provider.LOCAL].available


def test_localhost_and_ipv6_loopback_are_this_computer(settings):
    settings.ASSISTANT_OLLAMA_URL = "http://localhost"
    assert providers.local_target() == ("127.0.0.1", 11434)
    settings.ASSISTANT_OLLAMA_URL = "http://[::1]:8080"
    assert providers.local_target() == ("::1", 8080)


def test_no_ollama_server_means_off(settings):
    settings.ASSISTANT_OLLAMA_URL = "http://127.0.0.1:9"  # nothing listens on the discard port
    settings.ASSISTANT_OLLAMA_MODEL = "example-local"
    providers._local_cache.update(at=0.0, url="")
    assert providers.local_models() is None
    with pytest.raises(providers.ProviderError, match="could not be reached"):
        providers.local("system", "user")
    with pytest.raises(providers.ProviderError, match="Unknown provider"):
        providers.write("offline", "system", "user")


# --- Settings --------------------------------------------------------------------------------


def test_the_assistant_is_off_until_an_administrator_turns_it_on(client, redis):
    user, org, finding = redis(enabled=False)
    client.force_login(user)
    page = client.get(detail_url(org, finding)).content.decode()
    assert "It is off for this organization." in page
    assert "Turn it on" in page
    response = client.post(
        reverse("assistant:settings", args=[org.slug]), {"enabled": "on", "provider": "offline"}
    )
    assert response.status_code == 302
    current = AssistantSettings.objects.get(organization=org)
    assert (current.enabled, current.provider, current.updated_by) == (True, "offline", user)
    event = AuditEvent.objects.get(action="assistant.settings_changed")
    assert event.details["before"] == {"enabled": False, "provider": "offline"}
    assert event.details["after"] == {"enabled": True, "provider": "offline"}
    page = client.get(detail_url(org, finding)).content.decode()
    assert "Explain this finding" in page
    assert "nothing leaves the platform" in page
    client.post(reverse("assistant:settings", args=[org.slug]), {"provider": "offline"})
    assert not AssistantSettings.objects.get(organization=org).enabled


def test_a_hosted_provider_needs_its_configuration_and_a_confirmation(client, redis, settings):
    user, org, _ = redis(enabled=False)
    client.force_login(user)
    url = reverse("assistant:settings", args=[org.slug])
    response = client.post(url, {"enabled": "on", "provider": "hosted"}, follow=True)
    assert "Hosted model is not available. Off: set ANTHROPIC_API_KEY" in response.content.decode()
    settings.ANTHROPIC_API_KEY = "test-key-not-real"
    settings.ASSISTANT_HOSTED_URL = HOSTED_URL
    settings.ASSISTANT_HOSTED_MODEL = "example-model-1"
    response = client.post(url, {"enabled": "on", "provider": "hosted"}, follow=True)
    assert "Confirm that redacted findings may be sent" in response.content.decode()
    assert not AssistantSettings.objects.filter(organization=org, enabled=True).exists()
    client.post(url, {"enabled": "on", "provider": "hosted", "confirm_external": "on"})
    assert AssistantSettings.objects.get(organization=org).provider == "hosted"
    event = AuditEvent.objects.get(action="assistant.settings_changed")
    assert event.details["destination"] == "api.example.net"
    response = client.post(url, {"enabled": "on", "provider": "nonsense"}, follow=True)
    assert "Choose one of the providers." in response.content.decode()


def test_only_administrators_change_the_settings(client, redis):
    user, org, _ = redis(role=ANALYST, enabled=False)
    client.force_login(user)
    page = client.get(reverse("assistant:overview", args=[org.slug])).content.decode()
    assert "Only an administrator" in page
    assert 'name="provider"' not in page
    response = client.post(reverse("assistant:settings", args=[org.slug]), {"enabled": "on"})
    assert response.status_code == 403


def test_the_overview_lists_providers_and_recent_drafts(client, redis, hosted):
    user, org, finding = redis()
    services.request_draft(finding, user=user)
    client.force_login(user)
    page = client.get(reverse("assistant:overview", args=[org.slug])).content.decode()
    assert "Remediation assistant" in page
    assert "example-model-1 at api.example.net" in page
    assert "1 to review" in page
    assert finding.title in page
    assert 'aria-current="page">Remediation assistant' in page  # the sidebar entry


# --- Drafts ----------------------------------------------------------------------------------


def test_an_analyst_gets_an_offline_draft_to_review(client, redis):
    user, org, finding = redis(role=ANALYST)
    client.force_login(user)
    response = client.post(reverse("assistant:request", args=[org.slug, finding.pk]))
    assert response.status_code == 302
    assert response.url.endswith("#assistant")
    draft = Draft.objects.get(finding=finding)
    assert (draft.status, draft.provider, draft.requested_by) == ("draft", "offline", user)
    assert draft.sent == ""
    assert draft.sent_bytes == 0
    assert draft.redactions == 0
    assert all(check["passed"] for check in draft.checks)
    event = AuditEvent.objects.get(action="assistant.draft_requested")
    assert event.details["provider"] == "offline"
    assert event.details["destination"] == ""
    assert AuditEvent.objects.get(action="assistant.draft_answered").details["status"] == "draft"
    page = client.get(detail_url(org, finding)).content.decode()
    assert '<span class="badge badge-warn">Draft</span>' in page
    assert "nobody has reviewed it yet" in page
    assert f'href="#src-{draft.pk}-S3"' in page
    assert "nothing left the platform" in page
    assert '<abbr title="Transmission Control Protocol' in page
    assert "Mark as reviewed" in page


def test_viewers_read_drafts_but_cannot_ask_or_review(client, redis, member):
    user, org, finding = redis()
    draft = services.request_draft(finding, user=user)
    viewer, _, _ = member(role=VIEWER, org=org)
    client.force_login(viewer)
    page = client.get(detail_url(org, finding)).content.decode()
    assert "What to do" in page
    assert "Mark as reviewed" not in page
    assert client.post(reverse("assistant:request", args=[org.slug, finding.pk])).status_code == 403
    review_url = reverse("assistant:review", args=[org.slug, draft.pk])
    assert client.post(review_url, {"decision": "reviewed"}).status_code == 403


def test_reviewing_and_discarding_are_audited(client, redis):
    user, org, finding = redis()
    draft = services.request_draft(finding, user=user)
    client.force_login(user)
    url = reverse("assistant:review", args=[org.slug, draft.pk])
    client.post(url, {"decision": "reviewed", "back": "draft"})
    draft.refresh_from_db()
    assert (draft.status, draft.reviewed_by) == ("reviewed", user)
    assert AuditEvent.objects.filter(action="assistant.draft_reviewed").exists()
    page = client.get(detail_url(org, finding)).content.decode()
    assert '<span class="badge badge-ok">Reviewed</span>' in page
    assert "Reviewed by" in page
    response = client.post(url, {"decision": "maybe"}, follow=True)
    assert "Unknown decision." in response.content.decode()
    client.post(url, {"decision": "discarded"})
    draft.refresh_from_db()
    assert draft.status == "discarded"
    assert AuditEvent.objects.filter(action="assistant.draft_discarded").exists()
    page = client.get(detail_url(org, finding)).content.decode()
    assert "Explain this finding" in page  # a discarded draft is no longer shown
    response = client.post(url, {"decision": "reviewed"}, follow=True)
    assert "Only a finished draft" in response.content.decode()


def test_requests_are_refused_with_a_reason(client, redis, settings):
    user, org, finding = redis(enabled=False)
    client.force_login(user)
    url = reverse("assistant:request", args=[org.slug, finding.pk])
    response = client.post(url, follow=True)
    assert "The assistant is off for this organization." in response.content.decode()
    AssistantSettings.objects.create(organization=org, enabled=True, provider=Provider.HOSTED)
    response = client.post(url, follow=True)
    assert "Hosted model is not available." in response.content.decode()


def test_a_hosted_draft_sends_only_redacted_sources_and_restores_them(redis, hosted):
    user, _org, finding = redis(provider=Provider.HOSTED)
    draft = services.request_draft(finding, user=user)
    assert draft.status == "pending"
    assert hosted.calls == []  # the request leaves only in the background, after the commit
    for secret in ("192.0.2.10", "cache.example.com", "Harbor Freight Works"):
        assert secret not in draft.sent
    assert "[ADDRESS-1]" in draft.sent
    assert "[NAME-1]" in draft.sent
    assert draft.replacements == {"[NAME-1]": "cache.example.com", "[ADDRESS-1]": "192.0.2.10"}
    assert draft.redactions == 2
    assert draft.sent_bytes == len((providers.SYSTEM_PROMPT + draft.sent).encode())
    event = AuditEvent.objects.get(action="assistant.draft_requested")
    assert event.details["destination"] == "api.example.net"
    assert event.details["redactions"] == 2
    services.write(draft.pk)
    draft.refresh_from_db()
    assert hosted.calls[0]["payload"]["messages"][0]["content"] == draft.sent
    assert draft.status == "draft", draft.checks
    assert draft.model == "example-model-1"
    assert draft.answer["summary"][0]["text"].startswith("A Redis data store answers at 192.0.2.10")
    assert "On cache.example.com that port is TCP 6380" in draft.answer["steps"][0]["text"]
    assert services.write(draft.pk).status == "draft"  # a finished draft is not asked again
    assert services.write(999999) is None


def test_the_background_task_runs_after_the_commit(
    redis, hosted, django_capture_on_commit_callbacks
):
    user, _, finding = redis(provider=Provider.HOSTED)
    with django_capture_on_commit_callbacks(execute=True):
        draft = services.request_draft(finding, user=user)
    draft.refresh_from_db()
    assert draft.status == "draft"
    assert len(hosted.calls) == 1


def test_a_failed_answer_is_kept_with_its_reasons_and_not_shown(client, redis, hosted):
    user, org, finding = redis(provider=Provider.HOSTED)
    hosted.body = recordings.load("hosted/invented-command")
    draft = services.request_draft(finding, user=user)
    services.write(draft.pk)
    draft.refresh_from_db()
    assert draft.status == "failed"
    assert "failed a check" in draft.error
    assert AuditEvent.objects.filter(action="assistant.draft_answered").last().details[
        "failed"
    ] == ["commands"]
    client.force_login(user)
    page = client.get(detail_url(org, finding)).content.decode()
    assert "The last draft failed" in page
    assert "Try again" in page
    page = client.get(reverse("assistant:draft", args=[org.slug, draft.pk])).content.decode()
    assert "kept so you can see why it was refused" in page
    assert "sudo" in page
    assert "Fail" in page


def test_a_provider_error_fails_the_draft(redis, hosted):
    user, _, finding = redis(provider=Provider.HOSTED)
    hosted.status, hosted.body = 529, b'{"error": {"type": "overloaded_error"}}'
    draft = services.request_draft(finding, user=user)
    services.write(draft.pk)
    draft.refresh_from_db()
    assert (draft.status, draft.error) == (
        "failed",
        "The hosted provider answered HTTP 529 (overloaded_error).",
    )


def test_one_draft_at_a_time_per_finding_and_an_hourly_limit(redis, hosted, settings, make_org):
    user, org, finding = redis(provider=Provider.HOSTED)
    first = services.request_draft(finding, user=user)
    with pytest.raises(services.AssistantError, match="already being written"):
        services.request_draft(finding, user=user)
    Draft.objects.filter(pk=first.pk).update(requested_at=timezone.now() - timedelta(minutes=20))
    second = services.request_draft(finding, user=user)  # the old one was interrupted
    first.refresh_from_db()
    assert (first.status, first.error) == ("failed", "Interrupted before an answer arrived.")
    services.write(second.pk)
    settings.ASSISTANT_DRAFTS_PER_HOUR = 2
    with pytest.raises(services.AssistantError, match="2 drafts with a model in the last hour"):
        services.request_draft(finding, user=user)
    AssistantSettings.objects.filter(organization=org).update(provider=Provider.OFFLINE)
    assert services.request_draft(finding, user=user).status == "draft"  # offline is not counted


def test_a_draft_says_when_the_finding_changed(client, redis):
    user, org, finding = redis()
    draft = services.request_draft(finding, user=user)
    assert not draft.stale
    Finding.objects.filter(pk=finding.pk).update(score=finding.score + 1)
    draft = Draft.objects.get(pk=draft.pk)
    assert draft.stale
    client.force_login(user)
    page = client.get(detail_url(org, finding)).content.decode()
    assert "priority changed after this draft was written" in page


def test_the_draft_page_shows_sources_checks_and_what_was_sent(client, redis, hosted):
    user, org, finding = redis(provider=Provider.HOSTED)
    draft = services.request_draft(finding, user=user)
    client.force_login(user)
    page = client.get(reverse("assistant:draft", args=[org.slug, draft.pk])).content.decode()
    assert '<span class="badge badge-running">Being written</span>' in page
    assert "[ADDRESS-1]" in page
    assert "Use only the numbered sources" in page
    finding_page = client.get(detail_url(org, finding)).content.decode()
    assert '<meta http-equiv="refresh" content="5">' in finding_page
    services.write(draft.pk)
    page = client.get(reverse("assistant:draft", args=[org.slug, draft.pk])).content.decode()
    assert "No invented commands" in page
    assert "2 values hidden" in page
    assert "knowledge/fingerprints/data-stores/redis.yaml, remediation step 1" in page
    assert "Further reading" in page
    client.post(
        reverse("assistant:review", args=[org.slug, draft.pk]),
        {"decision": "reviewed", "back": "draft"},
    )
    assert Draft.objects.get(pk=draft.pk).status == "reviewed"


def test_drafts_of_another_organization_are_not_found(client, redis, member):
    user, org, finding = redis()
    draft = services.request_draft(finding, user=user)
    stranger, other, _ = member(role=ADMIN)
    client.force_login(stranger)
    assert client.get(reverse("assistant:draft", args=[org.slug, draft.pk])).status_code == 404
    assert client.get(reverse("assistant:draft", args=[other.slug, draft.pk])).status_code == 404
    response = client.post(
        reverse("assistant:review", args=[other.slug, draft.pk]), {"decision": "discarded"}
    )
    assert response.status_code == 404


# --- Training --------------------------------------------------------------------------------


def test_training_organizations_get_two_offline_drafts_once(redis, member):
    user, org, _finding = redis(enabled=False)
    run_import(
        org,
        [Row(ip="192.0.2.11", port=3389, protocol="rdp", observed_at=T1)],
        source="inventory",
    )
    assert training.record_training_drafts(org, user)
    assert not training.record_training_drafts(org, user)
    current = AssistantSettings.objects.get(organization=org)
    assert (current.enabled, current.provider) == (True, "offline")
    drafts = list(Draft.objects.filter(organization=org).order_by("pk"))
    assert [draft.status for draft in drafts] == ["reviewed", "draft"]
    assert drafts[0].finding.priority_rank >= drafts[1].finding.priority_rank
    AssistantSettings.objects.filter(organization=org).update(enabled=False)
    assert not training.enable(org)  # a choice someone made is kept
    assert not AssistantSettings.objects.get(organization=org).enabled
