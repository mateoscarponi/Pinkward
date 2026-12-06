"""Ticket and chat integrations (ADR 0015): what each kind sends and in which shape, how tickets
follow their findings, waits and pauses, signed messages back, the pages and the training story.

Nothing leaves the test. Every answer comes from a fake of the outbound guard's last step
(``netsafe.https_request``) that plays GitHub, Jira, Slack, Teams and a webhook receiver, so the
guard's own list of allowed hosts, and each integration's check of its own host, run for real.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import urllib.parse
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime

import pytest
from django.core.management import call_command
from django.urls import reverse
from django.utils import timezone

from core import local_mode, netsafe
from core.models import AuditEvent
from integrations import content, kinds, secrets, services, sync, tasks, training, transport, views
from integrations.models import Delivery, InboundEvent, Integration, TicketLink
from inventory.management.commands.load_training_data import DEFAULT_NAMES
from inventory.models import Asset
from orgs.models import Membership, Organization
from remediation.models import Finding, PlanStep
from remediation.prioritization import PRIORITY_RANK
from scopes.models import Scope
from tests.test_inventory_import import verified_scope

pytestmark = pytest.mark.django_db

IMMEDIATE = Finding.Priority.IMMEDIATE
URGENT = Finding.Priority.URGENT
PLANNED = Finding.Priority.PLANNED
REPOSITORY = "acme-example/infrastructure"
SECRET = "It's a Secret to Everybody"  # GitHub's and Jira's documented test secret (R14.2, R14.3)
SLACK_URL = "https://hooks.slack.com/services/T000/B000/XXXXXXXX"
TEAMS_HOST = "default1a2b3c.12.environment.api.powerplatform.com"
TEAMS_URL = (
    f"https://{TEAMS_HOST}:443/powerautomate/automations/direct/workflows/abc/triggers/manual"
    "/paths/invoke?api-version=1"
)
WEBHOOK_URL = "https://hooks.example.com/breakwater"


# --- A tracker behind the guard ----------------------------------------------------------------


def _result(status, answer=b"", headers=None):
    if not isinstance(answer, bytes):
        answer = json.dumps(answer).encode()
    return netsafe.FetchResult(status, answer, False, "203.0.113.10", headers or {})


class Tracker:
    """GitHub, Jira, Slack, Teams and a webhook receiver, as the outbound guard's last step."""

    def __init__(self):
        self.calls: list[dict] = []
        self.script: list = []  # answers (status, body[, headers]) or exceptions, used first
        self.lose_next = False  # do the next request, then lose its answer (a timeout)
        self.issues: dict[int, dict] = {}
        self.jira: dict[str, dict] = {}
        self.transitions = [
            {"id": "11", "to": {"statusCategory": {"key": "new"}}},
            {"id": "21", "to": {"statusCategory": {"key": "indeterminate"}}},
            {"id": "31", "to": {"statusCategory": {"key": "done"}}},
        ]

    def __call__(self, method, host, path, *, body=None, headers=None, max_bytes, timeout):
        try:
            sent = json.loads(body) if body else None
        except ValueError:
            sent = None
        self.calls.append(
            {
                "method": method,
                "host": host,
                "path": path,
                "json": sent,
                "body": body,
                "headers": dict(headers or {}),
            }
        )
        if self.script:
            item = self.script.pop(0)
            if isinstance(item, Exception):
                raise item
            return _result(*item)
        answer = self.answer(method, host, path, sent or {})
        if self.lose_next:
            self.lose_next = False
            raise netsafe.FetchError("timed out")
        return answer

    def sent(self, host=None, method=None):
        return [
            call
            for call in self.calls
            if (host is None or call["host"] == host)
            and (method is None or call["method"] == method)
        ]

    def answer(self, method, host, path, sent):
        if host == "api.github.com":
            return self.github(method, path, sent)
        if host.endswith(".atlassian.net"):
            return self.jira_answer(method, path, sent)
        if host == "hooks.slack.com":
            return _result(200, b"ok")
        if host.endswith(services.TEAMS_SUFFIXES):
            return _result(202)
        return _result(200)

    def github(self, method, path, sent):
        route = path.split("?")[0]
        if method == "GET" and route.count("/") == 3:
            return _result(200, {"full_name": route.removeprefix("/repos/"), "has_issues": True})
        if route.endswith("/issues"):
            if method == "GET":
                listed = [dict(issue, number=n) for n, issue in sorted(self.issues.items())]
                return _result(200, listed[::-1])
            number = len(self.issues) + 1
            self.issues[number] = {**sent, "state": "open", "comments": []}
            return _result(201, {"number": number, "html_url": "javascript:alert(1)"})
        number = int(route.split("/issues/")[1].split("/")[0])
        issue = self.issues.get(number)
        if issue is None:
            return _result(404, {"message": "Not Found"})
        if method == "PATCH":
            issue.update(sent)
            return _result(200, {"number": number})
        issue["comments"].append(sent["body"])
        return _result(201, {"id": 1})

    def jira_answer(self, method, path, sent):
        route, _, query = path.partition("?")
        route = route.removeprefix("/rest/api/3")
        if route == "/myself":
            return _result(200, {"displayName": "Ops automation"})
        if route.startswith("/project/"):
            return _result(200, {"key": route.rpartition("/")[2]})
        if route == "/search/jql":
            jql = urllib.parse.parse_qs(query)["jql"][0]
            label = jql.split('"')[1]
            found = [{"key": key} for key, issue in self.jira.items() if label in issue["labels"]]
            return _result(200, {"issues": found})
        if route == "/issue" and method == "POST":
            key = f"OPS-{len(self.jira) + 1}"
            fields = sent["fields"]
            self.jira[key] = {
                "fields": fields,
                "labels": fields["labels"],
                "category": "new",
                "moves": [],
                "comments": [],
            }
            return _result(201, {"id": "10001", "key": key})
        key = route.split("/")[2]
        issue = self.jira.get(key)
        if issue is None:
            return _result(404, {"errorMessages": ["Issue does not exist."]})
        if route.endswith("/transitions"):
            if method == "GET":
                return _result(200, {"transitions": self.transitions})
            chosen = next(t for t in self.transitions if t["id"] == sent["transition"]["id"])
            issue["category"] = chosen["to"]["statusCategory"]["key"]
            issue["moves"].append(chosen["id"])
            return _result(204)
        if route.endswith("/comment"):
            issue["comments"].append(sent["body"])
            return _result(201, {"id": "1"})
        if method == "PUT":
            issue["fields"].update(sent["fields"])
            return _result(204)
        status = {"statusCategory": {"key": issue["category"]}}
        return _result(200, {"key": key, "fields": {"status": status}})


@pytest.fixture
def tracker(monkeypatch):
    fake = Tracker()
    monkeypatch.setattr(netsafe, "https_request", fake)
    return fake


@pytest.fixture
def org(member):
    user, organization, _ = member(role=Membership.Role.ADMIN)
    organization.user = user
    organization.network = verified_scope(organization, "198.51.100.0/24")
    organization.domain = verified_scope(organization, "example.com", kind=Scope.Kind.DOMAIN)
    return organization


@pytest.fixture
def env(monkeypatch):
    """Set an integration's environment variables, as an operator would."""

    def _set(integration, **parts):
        for part, value in parts.items():
            monkeypatch.setenv(secrets.name(integration, part.upper()), value)

    return _set


_ports = iter(range(1000, 60000))


def make_finding(org, priority=URGENT, *, status=Finding.Status.OPEN, title=None, days=7):
    now = timezone.now()
    port = next(_ports)
    asset = Asset.objects.create(
        organization=org,
        scope=org.network,
        ip="198.51.100.20",
        port=port,
        hostname="vpn.example.com",
        first_seen=now,
        last_seen=now,
    )
    finding = Finding.objects.create(
        organization=org,
        asset=asset,
        fingerprint_id="redis",
        title=title or f"Open service on port {port}",
        priority=priority,
        priority_rank=PRIORITY_RANK[priority],
        score=60,
        decision={"reasons": ["Anyone on the internet can reach it.", "It holds sessions."]},
        status=status,
        first_seen=now,
        last_seen=now,
        due_at=now + timedelta(days=days) if days else None,
    )
    PlanStep.objects.create(finding=finding, order=1, title="Close the port", detail="")
    return finding


def make(org, kind="github", **extra):
    defaults = {
        "github": {"name": "Infrastructure", "repository": REPOSITORY},
        "jira": {"name": "Ops", "site": "acme-example.atlassian.net", "project": "OPS"},
        "slack": {"name": "#alerts", "detail": Integration.Detail.BRIEF},
        "teams": {"name": "Security channel", "detail": Integration.Detail.BRIEF},
        "webhook": {"name": "Our system", "url": WEBHOOK_URL},
    }[kind]
    return Integration.objects.create(organization=org, kind=kind, **{**defaults, **extra})


def ready(org, env, kind="github", **extra):
    integration = make(org, kind, **extra)
    values = {
        "github": {"token": "github_pat_test", "secret": SECRET},
        "jira": {"user": "ops@example.com", "token": "jira-token", "secret": SECRET},
        "slack": {"url": SLACK_URL},
        "teams": {"url": TEAMS_URL},
        "webhook": {"secret": "whsec_" + base64.b64encode(b"k" * 32).decode()},
    }[kind]
    env(integration, **values)
    return integration


def resolve(finding, *, verified=True):
    now = timezone.now()
    finding.status = Finding.Status.RESOLVED
    finding.resolved_at = now
    finding.verified_fixed_at = now if verified else None
    finding.resolution = "Verified fixed by retest" if verified else "No longer seen"
    finding.save()


def actions(integration):
    return list(integration.deliveries.order_by("pk").values_list("action", "reason", "status"))


# --- Signatures and secrets --------------------------------------------------------------------


def test_signatures_match_the_documented_test_vectors():
    github = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
    jira = "sha256=a4771c39fbe90f317c7824e83ddef3caae9cb3d976c214ace1f2937e133263c9"
    assert kinds.signed(SECRET, b"Hello, World!", github)
    assert kinds.signed(SECRET, b"Hello World!", jira)
    assert not kinds.signed(SECRET, b"Hello World!", github)
    assert not kinds.signed("", b"Hello, World!", github)  # no secret, no message
    assert not kinds.signed(SECRET, b"Hello, World!", "")
    assert not kinds.signed(SECRET, b"Hello, World!", "sha256=é")  # not even compared


def test_standard_webhooks_signatures():
    key = b"0123456789abcdef0123456789abcdef"
    secret = "whsec_" + base64.b64encode(key).decode()
    body = b'{"type":"ping"}'
    expected = base64.b64encode(
        hmac.new(key, b"msg_1.1700000000." + body, hashlib.sha256).digest()
    ).decode()
    assert kinds.standard_signature(secret, "msg_1", "1700000000", body) == expected
    plain = base64.b64encode(
        hmac.new(b"plain", b"msg_1.1700000000." + body, hashlib.sha256).digest()
    ).decode()
    assert kinds.standard_signature("plain", "msg_1", "1700000000", body) == plain
    broken = kinds.standard_signature("whsec_not*base64", "msg_1", "1700000000", body)
    assert (
        broken
        == base64.b64encode(
            hmac.new(b"whsec_not*base64", b"msg_1.1700000000." + body, hashlib.sha256).digest()
        ).decode()
    )


def test_secrets_live_in_the_environment_under_the_integrations_reference(org, env):
    integration = make(org, "jira")
    assert len(integration.reference) == 8
    assert set(integration.reference) <= set("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")
    assert secrets.missing(integration) == [
        f"INTEGRATION_{integration.reference}_USER",
        f"INTEGRATION_{integration.reference}_TOKEN",
    ]
    assert not secrets.configured(integration)
    env(integration, user="ops@example.com", token="  jira-token  ")
    assert secrets.read(integration, secrets.TOKEN) == "jira-token"
    assert secrets.configured(integration)
    assert not secrets.can_receive(integration)
    env(integration, secret=SECRET)
    assert secrets.can_receive(integration)
    rows = secrets.needed(integration)
    assert [row["name"].rpartition("_")[2] for row in rows] == ["USER", "TOKEN", "SECRET"]
    assert all(row["set"] for row in rows)
    assert [row["for_receiving"] for row in rows] == [False, False, True]
    assert "jira-token" not in json.dumps(rows)
    slack = make(org, "slack")
    assert not secrets.can_receive(slack)
    webhook = make(org, "webhook")
    assert [row["for_receiving"] for row in secrets.needed(webhook)] == [False]


# --- Where integrations may send ---------------------------------------------------------------


def test_the_guard_lets_through_only_configured_integrations_at_their_own_hosts(org, env, settings):
    assert services.allowed_hosts() == set()
    ready(org, env, "github")
    ready(org, env, "jira")
    ready(org, env, "slack")
    ready(org, env, "teams")
    ready(org, env, "webhook")
    assert services.allowed_hosts() == {
        "api.github.com",
        "acme-example.atlassian.net",
        "hooks.slack.com",
        TEAMS_HOST,
        "hooks.example.com",
    }
    assert netsafe.api_allows("integrations", "hooks.slack.com")
    make(org, "github", name="Not configured")  # no token: adds nothing, removes nothing
    wrong = ready(org, env, "slack", name="Wrong")
    env(wrong, url="https://hooks.example.net/not-slack")
    teams = ready(org, env, "teams", name="Elsewhere")
    env(teams, url="https://teams.example.net/hook")
    off = ready(org, env, "webhook", name="Off", url="https://off.example.com/x", enabled=False)
    assert "hooks.example.net" not in services.allowed_hosts()
    assert "teams.example.net" not in services.allowed_hosts()
    assert "off.example.com" not in services.allowed_hosts()
    settings.INTEGRATION_WEBHOOK_HOSTS = ["teams.example.net"]
    assert "teams.example.net" in services.allowed_hosts()
    assert services.destination(off) == ("off.example.com", "")
    # A webhook outside every verified domain, and a training organization, reach nothing.
    Scope.objects.filter(pk=org.domain.pk).update(verified_until=timezone.now())
    assert "hooks.example.com" not in services.allowed_hosts()
    host, why = services.destination(Integration.objects.get(name="Our system"))
    assert host is None
    assert "not inside a domain" in why


def test_each_kind_checks_what_it_is_given(org, settings):
    def clean(kind, **data):
        return services._clean(org, kind, {"name": "Name", **data})

    assert clean("github", repository="https://github.com/acme-example/infra/")["repository"] == (
        "acme-example/infra"
    )
    for repository in ("acme", "acme/infra.git", "-acme/infra", "acme/in fra", ""):
        with pytest.raises(services.IntegrationError, match="owner/name"):
            clean("github", repository=repository)
    jira = clean("jira", site="https://ACME-example.atlassian.net/", project="ops")
    assert (jira["site"], jira["project"], jira["issue_type"]) == (
        "acme-example.atlassian.net",
        "OPS",
        "Task",
    )
    with pytest.raises(services.IntegrationError, match="Jira Cloud site"):
        clean("jira", site="jira.example.com", project="OPS")
    with pytest.raises(services.IntegrationError, match="Jira Cloud site"):
        clean("jira", site="a.b.atlassian.net", project="OPS")
    with pytest.raises(services.IntegrationError, match="project key"):
        clean("jira", site="acme.atlassian.net", project="1OPS")
    with pytest.raises(services.IntegrationError, match="issue type"):
        clean("jira", site="acme.atlassian.net", project="OPS", issue_type="Task<script>")
    assert clean("webhook", url="https://sub.example.com/hook")["url"] == (
        "https://sub.example.com/hook"
    )
    for url in ("http://example.com/hook", "https://192.0.2.1/hook", "https://example.com:8443/"):
        with pytest.raises(services.IntegrationError, match="https://"):
            clean("webhook", url=url)
    with pytest.raises(services.IntegrationError, match="not inside a domain"):
        clean("webhook", url="https://hooks.example.net/x")
    settings.INTEGRATION_WEBHOOK_HOSTS = ["hooks.example.net"]
    assert clean("webhook", url="https://hooks.example.net/x")
    assert clean("slack")["detail"] == Integration.Detail.BRIEF
    assert clean("github", repository="a/b")["detail"] == Integration.Detail.FULL
    with pytest.raises(services.IntegrationError, match="where the findings go"):
        clean("email")
    with pytest.raises(services.IntegrationError, match="name"):
        services._clean(org, "slack", {"name": "  "})
    with pytest.raises(services.IntegrationError, match="lowest priority"):
        clean("slack", min_priority="whenever")
    with pytest.raises(services.IntegrationError, match="how much"):
        clean("slack", detail="everything")


def test_problems_say_what_is_missing(org, env):
    slack = make(org, "slack")
    assert services.problems(slack) == [
        f"Missing in the environment: INTEGRATION_{slack.reference}_URL."
    ]
    env(slack, url="https://hooks.example.net/x")
    assert "not a Slack incoming webhook address" in services.problems(slack)[0]
    teams = make(org, "teams")
    env(teams, url=f"http://{TEAMS_HOST}/x")
    assert "not the address of a Teams workflow" in services.problems(teams)[0]
    env(teams, url="https://prod-00.westus.logic.azure.com:443/workflows/abc/triggers/manual/x")
    assert services.problems(teams) == []  # a workflow made before the move still works
    webhook = make(org, "webhook", url="not an address")
    assert any("not an https:// address" in problem for problem in services.problems(webhook))
    training_org = Organization.objects.create(name="Practice", slug="practice", is_training=True)
    assert services.problems(make(training_org, "slack")) == []
    assert services.suggested_secret().startswith("whsec_")
    assert len(base64.b64decode(services.suggested_secret().removeprefix("whsec_"))) == 32


# --- What a ticket says ------------------------------------------------------------------------


def test_a_full_ticket_explains_the_fix_and_a_brief_one_only_points_to_it(org, settings):
    settings.PLATFORM_URL = "https://breakwater.example.com/"
    finding = make_finding(org, IMMEDIATE, title="Redis or Valkey key-value store")
    link = TicketLink.objects.create(
        integration=make(org), finding=finding, task_id="BW-TEST-1", state=TicketLink.State.OPEN
    )
    task = content.task_for(link)
    assert task.title.startswith("[Immediate] Redis or Valkey key-value store on 198.51.100.20:")
    page = reverse("remediation:detail", args=[org.slug, finding.pk])
    assert task.link == f"https://breakwater.example.com{page}"
    text = content.markdown(task)
    assert "**Why:** Anyone on the internet can reach it. It holds sessions." in text
    assert "- [ ] Close the port" in text
    assert "(vpn.example.com)" in text
    assert text.endswith("<!-- breakwater-task: BW-TEST-1 -->")
    document = content.adf(task)
    assert document["type"] == "doc"
    assert any(node["type"] == "bulletList" for node in document["content"])
    assert document["content"][-1]["content"][0]["text"] == "breakwater-task: BW-TEST-1"
    brief = TicketLink.objects.create(
        integration=make(org, "slack"), finding=finding, task_id="BW-TEST-2"
    )
    short = content.task_for(brief)
    assert short.title == "[Immediate] Redis or Valkey key-value store"
    assert (short.where, short.reasons, short.steps) == ("", [], [])
    settings.PLATFORM_URL = ""
    assert content.task_for(link).link == ""
    long = make_finding(org, IMMEDIATE, title="x" * 200)
    long_link = TicketLink.objects.create(integration=make(org), finding=long, task_id="BW-T-3")
    assert len(content.task_for(long_link).title) == content.TITLE_LENGTH


def test_chat_messages_escape_what_they_quote(org):
    finding = make_finding(org, IMMEDIATE, title="Panel <admin> & more")
    link = TicketLink.objects.create(
        integration=make(org, "slack"), finding=finding, task_id="BW-TEST-1"
    )
    task = content.task_for(link)
    message = content.slack(task, action="open")
    assert "Panel &lt;admin&gt; &amp; more" in message["blocks"][0]["text"]["text"]
    assert message["text"].startswith("New finding to fix: ")
    card = content.teams(task, action="close", reason="verified", note_text="Verified fixed.")
    adaptive = card["attachments"][0]
    assert adaptive["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert adaptive["content"]["body"][0]["text"] == "Verified fixed"
    assert {"title": "Fix by", "value": task.due} in adaptive["content"]["body"][-1]["facts"]
    assert content.headline("update", "deadline") == "Update"
    assert content.headline("reopen", "still_present") == "Reopened"
    event = content.event(link, action="close", reason="verified")
    assert event["type"] == "task.closed"
    assert event["data"]["task"] == "BW-TEST-1"
    assert "where" not in event["data"]  # a brief integration
    assert content.statuses()["mitigated"]


# --- Sending -----------------------------------------------------------------------------------


def test_github_issues_follow_their_findings(org, env, tracker):
    integration = ready(org, env, "github")
    urgent = make_finding(org, URGENT)
    make_finding(org, PLANNED)  # below the threshold: stays in the platform
    counts = sync.run()
    assert counts["new"] == 1
    assert counts["sent"] == 1
    create = tracker.sent("api.github.com", "POST")[0]
    assert create["path"] == f"/repos/{REPOSITORY}/issues"
    assert create["headers"]["Authorization"] == "Bearer github_pat_test"
    assert create["headers"]["X-GitHub-Api-Version"] == kinds.GITHUB_VERSION
    assert create["json"]["labels"] == ["breakwater"]
    link = TicketLink.objects.get(integration=integration, finding=urgent)
    assert create["json"]["body"].endswith(f"<!-- breakwater-task: {link.task_id} -->")
    assert (link.state, link.remote_id) == (TicketLink.State.OPEN, "1")
    # The address of the issue is built by the platform, never taken from the answer.
    assert link.remote_url == f"https://github.com/{REPOSITORY}/issues/1"
    assert sync.run()["queued"] == 0  # nothing changed, nothing sent

    urgent.priority, urgent.priority_rank = IMMEDIATE, PRIORITY_RANK[IMMEDIATE]
    urgent.save()
    sync.run()
    update = tracker.sent("api.github.com", "PATCH")[-1]
    assert "labels" not in update["json"]  # labels the team added stay
    assert update["json"]["title"].startswith("[Immediate]")
    assert tracker.issues[1]["comments"][-1].startswith("Priority is now Immediate.")

    urgent.due_at = timezone.now() + timedelta(days=2)
    urgent.save()
    sync.run()
    assert actions(integration)[-1] == ("update", "deadline", "sent")

    resolve(urgent)
    sync.run()
    assert tracker.issues[1]["state"] == "closed"
    assert tracker.issues[1]["state_reason"] == "completed"
    assert tracker.issues[1]["comments"][-1].startswith("Verified fixed: Verified fixed by retest")
    link.refresh_from_db()
    assert (link.state, link.closed_by) == (TicketLink.State.CLOSED, TicketLink.ClosedBy.PLATFORM)

    urgent.status, urgent.status_note = Finding.Status.OPEN, "Seen again by monitoring."
    urgent.save()
    sync.run()
    assert tracker.issues[1]["state"] == "open"
    assert tracker.issues[1]["state_reason"] == "reopened"
    assert tracker.issues[1]["comments"][-1] == "Reopened: Seen again by monitoring."
    assert [a for a, _, _ in actions(integration)] == [
        "open",
        "update",
        "update",
        "close",
        "reopen",
    ]


def test_accepted_risks_close_as_not_planned_and_unverified_fixes_only_comment(org, env, tracker):
    integration = ready(org, env, "github")
    accepted, resolved, reported = (make_finding(org) for _ in range(3))
    sync.run()
    accepted.status = Finding.Status.ACCEPTED
    accepted.save()
    resolve(resolved, verified=False)
    reported.status = Finding.Status.MITIGATED
    reported.save()
    sync.run()
    numbers = {link.finding_id: int(link.remote_id) for link in integration.links.all()}
    assert tracker.issues[numbers[accepted.pk]]["state_reason"] == "not_planned"
    assert "Risk accepted" in tracker.issues[numbers[accepted.pk]]["comments"][-1]
    assert tracker.issues[numbers[resolved.pk]]["state"] == "open"
    assert "no retest confirmed the fix" in tracker.issues[numbers[resolved.pk]]["comments"][-1]
    assert "A retest will confirm it" in tracker.issues[numbers[reported.pk]]["comments"][-1]
    reported.status, reported.status_note = Finding.Status.OPEN, "A retest found it still there."
    reported.save()
    sync.run()
    assert tracker.issues[numbers[reported.pk]]["comments"][-1] == (
        "The fix was not confirmed: A retest found it still there."
    )
    resolve(resolved)  # a retest verified it after all: now the issue closes
    sync.run()
    assert tracker.issues[numbers[resolved.pk]]["state"] == "closed"
    assert tracker.issues[numbers[resolved.pk]]["state_reason"] == "completed"
    assert tracker.issues[numbers[resolved.pk]]["comments"][-1].startswith("Verified fixed")
    assert sync.run()["queued"] == 0


def test_jira_issues_move_through_the_workflow(org, env, tracker):
    integration = ready(org, env, "jira", issue_type="Bug")
    finding = make_finding(org, IMMEDIATE)
    sync.run()
    create = tracker.sent("acme-example.atlassian.net", "POST")[0]
    assert create["path"] == "/rest/api/3/issue"
    fields = create["json"]["fields"]
    assert fields["project"] == {"key": "OPS"}
    assert fields["issuetype"] == {"name": "Bug"}
    assert fields["description"]["type"] == "doc"
    link = TicketLink.objects.get(integration=integration)
    assert fields["labels"] == ["breakwater", link.task_id.lower()]
    auth = base64.b64decode(create["headers"]["Authorization"].removeprefix("Basic ")).decode()
    assert auth == "ops@example.com:jira-token"
    assert (link.remote_id, link.remote_url) == (
        "OPS-1",
        "https://acme-example.atlassian.net/browse/OPS-1",
    )
    finding.due_at += timedelta(days=1)
    finding.save()
    sync.run()
    assert tracker.sent("acme-example.atlassian.net", "PUT")
    resolve(finding)
    sync.run()
    assert tracker.jira["OPS-1"]["category"] == "done"
    assert tracker.jira["OPS-1"]["moves"] == ["31"]
    finding.status = Finding.Status.OPEN
    finding.save()
    sync.run()
    assert tracker.jira["OPS-1"]["moves"] == ["31", "11"]
    assert len(tracker.jira["OPS-1"]["comments"]) == 2
    # A retry after the move went through does not move it twice.
    kinds.Jira().move(link, ("new", "indeterminate"))
    assert tracker.jira["OPS-1"]["moves"] == ["31", "11"]
    # A workflow without a way to done: the message fails, the integration keeps working.
    tracker.transitions = tracker.transitions[:2]
    resolve(finding)
    sync.run()
    integration.refresh_from_db()
    assert actions(integration)[-1][2] == "failed"
    assert "move it by hand" in integration.last_error
    assert integration.paused_reason == ""


def test_chat_hears_only_the_news(org, env, tracker):
    integration = ready(org, env, "slack", min_priority=URGENT)
    finding = make_finding(org, URGENT)
    sync.run()
    posted = tracker.sent("hooks.slack.com")
    assert posted[0]["path"].startswith("/services/")
    assert posted[0]["json"]["text"].startswith("New finding to fix: [Urgent]")
    finding.due_at += timedelta(days=3)
    finding.status = Finding.Status.MITIGATED
    finding.save()
    assert sync.run()["quiet"] == 1
    finding.priority, finding.priority_rank = PLANNED, PRIORITY_RANK[PLANNED]
    finding.status = Finding.Status.OPEN
    finding.save()
    sync.run()
    sync.run()
    finding.priority, finding.priority_rank = IMMEDIATE, PRIORITY_RANK[IMMEDIATE]
    finding.save()
    sync.run()
    assert tracker.sent("hooks.slack.com")[-1]["json"]["text"].startswith("Priority raised:")
    resolve(finding)
    sync.run()
    assert tracker.sent("hooks.slack.com")[-1]["json"]["text"].startswith("Verified fixed:")
    assert len(tracker.sent("hooks.slack.com")) == 3
    assert [a for a, _, s in actions(integration) if s == "sent"] == ["open", "update", "close"]


def test_teams_and_webhooks_get_their_own_shapes(org, env, tracker):
    ready(org, env, "teams", min_priority=IMMEDIATE)
    webhook = ready(org, env, "webhook", min_priority=IMMEDIATE)
    finding = make_finding(org, IMMEDIATE)
    sync.run()
    card = tracker.sent(TEAMS_HOST)[0]
    assert card["path"].startswith("/powerautomate/automations/direct/workflows/abc/")
    assert card["path"].endswith("/paths/invoke?api-version=1")
    assert card["json"]["type"] == "message"
    sent = tracker.sent("hooks.example.com")[0]
    assert sent["json"]["type"] == "task.opened"
    assert sent["json"]["data"]["where"].startswith("198.51.100.20:")
    headers = sent["headers"]
    secret = secrets.read(webhook, secrets.SECRET)
    expected = kinds.standard_signature(
        secret, headers["webhook-id"], headers["webhook-timestamp"], sent["body"]
    )
    assert headers["webhook-signature"] == f"v1,{expected}"
    # The same identifier on every try, so the receiver can drop a repeat.
    resolve(finding)
    tracker.script = [(503, b"")]
    sync.run(integration=webhook)
    retried = webhook.deliveries.get(action="close")
    assert retried.status == Delivery.Status.PENDING
    sync.deliver_due(now=retried.next_attempt_at + timedelta(seconds=1), integration=webhook)
    first, second = tracker.sent("hooks.example.com")[-2:]
    assert first["headers"]["webhook-id"] == second["headers"]["webhook-id"]
    assert second["json"]["type"] == "task.closed"


def test_new_findings_come_a_few_at_a_time_and_one_can_be_sent_by_hand(
    org, env, tracker, monkeypatch
):
    integration = ready(org, env, "github", min_priority=IMMEDIATE)
    monkeypatch.setattr(sync, "MAX_NEW_PER_RUN", 2)
    for _ in range(3):
        make_finding(org, IMMEDIATE)
    planned = make_finding(org, PLANNED)
    assert sync.reconcile(integration)["new"] == 2
    assert sync.reconcile(integration)["new"] == 1
    assert sync.reconcile(integration)["new"] == 0
    link = services.send_finding(integration, planned, user=org.user)
    assert link.task_id == f"BW-{integration.reference}-{planned.pk}"
    with pytest.raises(services.IntegrationError, match="already in"):
        services.send_finding(integration, planned, user=org.user)
    other = make_finding(org, PLANNED, status=Finding.Status.RESOLVED)
    with pytest.raises(services.IntegrationError, match="Only open findings"):
        services.send_finding(integration, other, user=org.user)
    elsewhere = Organization.objects.create(name="Other", slug="other")
    stranger = make(elsewhere)
    with pytest.raises(services.IntegrationError, match="another organization"):
        services.send_finding(stranger, planned, user=org.user)
    integration.enabled = False
    integration.save()
    with pytest.raises(services.IntegrationError, match="turned off"):
        services.send_finding(integration, make_finding(org), user=org.user)
    assert sync.reconcile(integration) == {"new": 0, "queued": 0, "quiet": 0}
    assert AuditEvent.objects.filter(action="integration.finding_sent").count() == 1


def test_a_message_no_longer_needed_is_not_sent(org, env, tracker):
    integration = ready(org, env, "github")
    finding = make_finding(org)
    sync.run()
    finding.priority, finding.priority_rank = IMMEDIATE, PRIORITY_RANK[IMMEDIATE]
    finding.save()
    sync.reconcile(integration)
    finding.priority, finding.priority_rank = URGENT, PRIORITY_RANK[URGENT]
    finding.save()
    assert sync.deliver_due(integration=integration)["skipped"] == 1
    assert actions(integration)[-1] == ("update", "priority", "skipped")
    assert len(tracker.sent("api.github.com", "PATCH")) == 0


# --- Waiting, trying again, pausing ------------------------------------------------------------


def test_waits_grow_and_honour_what_the_other_side_asks(monkeypatch):
    monkeypatch.setattr(sync._random, "uniform", lambda low, high: 1.0)
    assert [sync.wait(n) for n in (1, 2, 3, 10)] == [60, 120, 240, 6 * 3600]
    assert sync.wait(1, retry_after=600) == 600
    assert sync.wait(1, retry_after=10**9) == sync.LONGEST_WAIT * 1.2
    monkeypatch.setattr(sync._random, "uniform", lambda low, high: low)
    assert sync.wait(1) == 48
    assert transport.retry_after({"retry-after": "30"}) == 30
    later = format_datetime(datetime.now(UTC) + timedelta(seconds=120), usegmt=True)
    assert 100 < transport.retry_after({"retry-after": later}) <= 120
    assert transport.retry_after({"retry-after": "soon"}) is None
    reset = str(int(datetime.now(UTC).timestamp()) + 90)
    github = {"x-ratelimit-remaining": "0", "x-ratelimit-reset": reset}
    assert 80 < transport.retry_after(github) <= 90
    assert transport.retry_after({"retry-after": "99999"}) == transport.MAX_RETRY_AFTER
    assert transport.retry_after({}) is None


def test_answers_decide_between_trying_again_and_stopping():
    def judged(status, body=b"", headers=None, missing_is_whole=True):
        try:
            transport.judge(
                transport.Answer(status, body, headers or {}),
                service="GitHub",
                missing_is_whole=missing_is_whole,
            )
        except transport.Retry as exc:
            return "retry", str(exc)
        except transport.Refused as exc:
            return ("whole" if exc.whole else "message"), str(exc)
        return "ok", ""

    assert judged(201)[0] == "ok"
    assert judged(429) == ("retry", "GitHub answered 429")
    assert judged(502)[0] == "retry"
    assert judged(403, headers={"Retry-After": "60"})[0] == "retry"
    assert judged(403, headers={"X-RateLimit-Remaining": "0"})[0] == "retry"
    # A rate limit, a gateway under load or a time to come back holds the whole integration; a
    # plain error does not.
    for status, headers, whole in (
        (429, {}, True),
        (503, {"Retry-After": "30"}, True),
        (403, {"x-ratelimit-remaining": "0"}, True),
        (502, {}, True),
        (500, {}, False),
    ):
        with pytest.raises(transport.Retry) as caught:
            transport.judge(transport.Answer(status, b"", headers), service="GitHub")
        assert caught.value.slow_down is whole
    assert judged(403, b'{"message": "Resource not accessible by personal access token"}') == (
        "whole",
        "GitHub answered 403: Resource not accessible by personal access token",
    )
    assert judged(401)[0] == "whole"
    assert judged(410, b"no_service")[1] == "GitHub answered 410: no_service"
    assert judged(301)[1].endswith("Redirects are never followed: check the address.")
    assert judged(404)[0] == "whole"
    assert judged(404, missing_is_whole=False)[0] == "message"
    jira = b'{"errorMessages": ["Field summary is required"], "errors": {"labels": "bad"}}'
    assert judged(400, jira)[1] == "GitHub answered 400: Field summary is required; labels: bad"
    assert judged(400, b"<html>Bad gateway</html>")[1] == "GitHub answered 400"
    assert judged(400, b'{"error": "invalid_payload"}')[1].endswith("invalid_payload")


def test_a_busy_tracker_is_tried_again_until_the_platform_gives_up(org, env, tracker):
    integration = ready(org, env, "github")
    make_finding(org)
    tracker.script = [(503, b"", {"Retry-After": "120"})]
    assert sync.run()["retry"] == 1
    delivery = integration.deliveries.get()
    assert (delivery.status, delivery.attempts, delivery.response_status) == ("pending", 1, 503)
    assert delivery.next_attempt_at >= timezone.now() + timedelta(seconds=119)
    assert "Trying again later" in delivery.last_error
    assert sync.deliver_due(integration=integration)["sent"] == 0  # not yet
    integration.refresh_from_db()
    assert integration.slowdowns == 1
    assert integration.is_waiting
    tracker.script = [(503, b"")] * (sync.MAX_ATTEMPTS - 1)
    while delivery.status == Delivery.Status.PENDING:
        moment = delivery.next_attempt_at + timedelta(seconds=1)
        sync.deliver_due(now=moment, integration=integration)
        delivery.refresh_from_db()
    assert delivery.attempts == sync.MAX_ATTEMPTS
    assert delivery.last_error.startswith(f"Gave up after {sync.MAX_ATTEMPTS} tries.")
    # After a failure a person decides: nothing more is queued for that ticket.
    assert sync.reconcile(integration)["queued"] == 0
    assert services.resume(integration, user=org.user) == 1
    integration.refresh_from_db()
    assert integration.slowdowns == sync.MAX_ATTEMPTS
    # However long each message waits, the whole integration waits an hour at most.
    assert integration.waiting_until <= moment + timedelta(seconds=sync.LONGEST_HOLD)
    assert sync.run(now=integration.waiting_until + timedelta(seconds=1))["sent"] == 1
    integration.refresh_from_db()
    assert (integration.slowdowns, integration.waiting_until) == (0, None)


def test_a_tracker_that_asks_to_slow_down_gets_nothing_until_the_time_it_gave(
    client, org, env, tracker, member
):
    viewer, _, _ = member(role=Membership.Role.VIEWER, org=org)
    integration = ready(org, env, "github")
    for _ in range(3):
        make_finding(org)
    limited = {"message": "You have exceeded a secondary rate limit."}
    tracker.script = [(403, limited, {"Retry-After": "300"})]
    assert sync.run()["retry"] == 1
    assert len(tracker.calls) == 1  # the other two messages were not even tried
    integration.refresh_from_db()
    assert integration.slowdowns == 1
    assert integration.waiting_until >= timezone.now() + timedelta(seconds=299)
    # Neither the minute's sync nor a test reaches it before then; the page says why.
    assert sync.run(now=timezone.now() + timedelta(minutes=2))["sent"] == 0
    with pytest.raises(services.IntegrationError, match="asked the platform to slow down"):
        services.check_connection(integration, user=org.user)
    assert len(tracker.calls) == 1
    client.force_login(viewer)
    page = client.get(reverse("integrations:detail", args=[org.slug, integration.pk]))
    assert "GitHub asked the platform to slow down" in page.content.decode()
    overview = client.get(reverse("integrations:overview", args=[org.slug]))
    assert b"Waiting" in overview.content
    # A limit that holds gets a longer wait each time; the first message that goes through
    # forgets it.
    later = integration.waiting_until + timedelta(seconds=1)
    tracker.script = [(429, b"")]
    assert sync.run(now=later)["retry"] == 1
    integration.refresh_from_db()
    assert integration.slowdowns == 2
    assert integration.waiting_until >= later + timedelta(seconds=96)
    assert sync.run(now=integration.waiting_until + timedelta(seconds=1))["sent"] == 3
    integration.refresh_from_db()
    assert (integration.slowdowns, integration.waiting_until) == (0, None)
    assert len(tracker.issues) == 3  # each made once, after the two refused tries


def test_each_integration_gets_a_few_messages_a_minute_and_an_hour(org, env, tracker, monkeypatch):
    monkeypatch.setattr(sync, "MAX_SENT_EACH_PER_RUN", 2)
    monkeypatch.setattr(sync, "MAX_SENT_EACH_PER_HOUR", 3)
    github = ready(org, env, "github")
    slack = ready(org, env, "slack")
    for _ in range(4):
        make_finding(org)
    sync.reconcile(github)
    sync.reconcile(slack)
    now = timezone.now()
    assert sync.deliver_due(now=now, limit=1)["sent"] == 1  # every integration together
    assert sync.run(now=now)["sent"] == 4  # two each in a minute
    assert sync.run(now=now + timedelta(minutes=1))["sent"] == 1  # three an hour: GitHub waits
    assert sync.run(now=now + timedelta(minutes=2))["sent"] == 0
    assert sync.run(now=now + timedelta(hours=1, minutes=3))["sent"] == 2
    assert len(tracker.sent("api.github.com", "POST")) == 4
    assert len(tracker.sent("hooks.slack.com")) == 4


def test_a_create_whose_answer_was_lost_is_found_instead_of_made_twice(org, env, tracker):
    github = ready(org, env, "github")
    jira = ready(org, env, "jira")
    make_finding(org)
    tracker.lose_next = True
    sync.run(integration=github)
    assert github.deliveries.get().attempts == 1
    assert len(tracker.issues) == 1  # it was made: only the answer was lost
    sync.deliver_due(now=timezone.now() + timedelta(hours=1), integration=github)
    assert len(tracker.issues) == 1
    assert github.links.get().remote_id == "1"
    tracker.lose_next = True
    sync.run(integration=jira)
    sync.deliver_due(now=timezone.now() + timedelta(hours=1), integration=jira)
    assert list(tracker.jira) == ["OPS-1"]
    assert jira.links.get().remote_id == "OPS-1"


def test_a_refused_token_pauses_the_integration_until_someone_tries_again(org, env, tracker):
    integration = ready(org, env, "github")
    make_finding(org)
    make_finding(org)
    tracker.script = [(401, {"message": "Bad credentials"})]
    counts = sync.run()
    assert counts["failed"] == 1
    integration.refresh_from_db()
    assert integration.paused_reason == "GitHub answered 401: Bad credentials"
    assert not sync.ready(integration)
    assert sync.run()["sent"] == 0  # paused: the other message waits
    event = AuditEvent.objects.get(action="integration.delivery_failed")
    assert event.details["paused"] is True
    assert services.resume(integration, user=org.user) == 1
    assert sync.run()["sent"] == 2
    integration.refresh_from_db()
    assert (integration.paused_reason, integration.last_error) == ("", "")


def test_a_refused_message_fails_alone_and_odd_answers_are_refused(org, env, tracker):
    integration = ready(org, env, "github")
    make_finding(org)
    tracker.script = [(422, {"message": "Validation Failed"})]
    sync.run()
    integration.refresh_from_db()
    assert integration.paused_reason == ""
    assert integration.last_error == "GitHub answered 422: Validation Failed"
    services.resume(integration, user=org.user)
    tracker.script = [(201, {"title": "no number"})]
    sync.run()
    assert "did not say which issue" in integration.deliveries.get().last_error
    jira = ready(org, env, "jira")
    tracker.script = [(201, {"key": "../../admin"})]
    sync.run(integration=jira)
    assert "did not say which issue" in jira.deliveries.get().last_error


def test_each_request_goes_to_the_integrations_own_host_checked_again(org, env, tracker):
    webhook = ready(org, env, "webhook")
    slack = ready(org, env, "slack", min_priority=URGENT)
    make_finding(org, IMMEDIATE)
    Scope.objects.filter(pk=org.domain.pk).update(verified_until=timezone.now())
    env(slack, url="https://hooks.example.net/elsewhere")
    sync.run()
    webhook.refresh_from_db()
    slack.refresh_from_db()
    assert "not inside a domain" in webhook.paused_reason
    assert "not a Slack incoming webhook address" in slack.paused_reason
    assert tracker.calls == []
    with pytest.raises(transport.Refused, match="not where this integration sends"):
        transport._check_destination(make(org, "github"), "https://api.example.com/x")
    with pytest.raises(transport.Refused, match="not allowed"):
        transport._check_destination(make(org, "github"), "http://api.github.com/")


def test_the_guard_refusing_or_a_silent_host_are_handled(org, env, tracker, monkeypatch):
    integration = ready(org, env, "github")
    make_finding(org)
    tracker.script = [netsafe.FetchError("connection reset")]
    sync.run()
    assert integration.deliveries.get().last_error.startswith("GitHub did not answer.")
    tracker.script = [netsafe.UnsafeDestinationError("resolves to a private address")]
    sync.deliver_due(now=timezone.now() + timedelta(hours=1))
    integration.refresh_from_db()
    assert integration.paused_reason.startswith("The address is not allowed: resolves")


def test_one_broken_message_does_not_stop_the_others(org, env, tracker, monkeypatch):
    integration = ready(org, env, "github")
    make_finding(org)
    make_finding(org)
    real = kinds.GitHub.perform
    broken = {"left": 1}

    def perform(self, delivery, link):
        if broken["left"]:
            broken["left"] -= 1
            raise RuntimeError("a bug")
        return real(self, delivery, link)

    monkeypatch.setattr(kinds.GitHub, "perform", perform)
    counts = sync.run()
    assert (counts["retry"], counts["sent"]) == (1, 1)
    waiting = integration.deliveries.get(status=Delivery.Status.PENDING)
    assert waiting.attempts == 1
    assert waiting.next_attempt_at > timezone.now()  # held for the lease, then tried again
    monkeypatch.setattr(sync, "MAX_ATTEMPTS", 2)
    broken["left"] = 1
    counts = sync.deliver_due(now=timezone.now() + timedelta(hours=1))
    assert counts["failed"] == 1
    assert integration.deliveries.filter(status=Delivery.Status.FAILED).count() == 1


# --- Messages from trackers --------------------------------------------------------------------


def _hub(body: bytes, secret: str = SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def _github_event(link, action="closed", reason="completed", *, at=None, repository=REPOSITORY):
    return {
        "action": action,
        "issue": {
            "number": int(link.remote_id),
            "state": "closed" if action == "closed" else "open",
            "state_reason": reason,
            "updated_at": (at or timezone.now()).isoformat(),
        },
        "repository": {"full_name": repository},
        "sender": {"login": "dana-ops"},
    }


def post_github(client, integration, payload, *, event="issues", delivery="d-1", secret=SECRET):
    body = json.dumps(payload).encode()
    return client.post(
        reverse("integration_hook", args=[integration.reference]),
        data=body,
        content_type="application/json",
        headers={
            "X-Hub-Signature-256": _hub(body, secret),
            "X-GitHub-Event": event,
            "X-GitHub-Delivery": delivery,
        },
    )


def test_closing_an_issue_reports_a_fix_and_only_a_retest_confirms_it(client, org, env, tracker):
    integration = ready(org, env, "github")
    finding = make_finding(org)
    sync.run()
    link = integration.links.get()
    answer = post_github(client, integration, _github_event(link))
    assert answer.status_code == 200
    assert answer.json() == {
        "outcome": "applied",
        "note": "The finding now waits for a retest to confirm the fix.",
        "new": True,
    }
    finding.refresh_from_db()
    link.refresh_from_db()
    assert finding.status == Finding.Status.MITIGATED
    assert finding.status_note == "Closed as done in Infrastructure (issue #1) by @dana-ops."
    assert finding.retest_note  # a retest is planned, or the page says why not
    assert (link.state, link.closed_by, link.awaiting_verification) == ("closed", "done", True)
    assert link.waits_for_retest
    assert AuditEvent.objects.filter(action="integration.ticket_changed").count() == 1
    again = post_github(client, integration, _github_event(link))
    assert again.json()["new"] is False  # the same delivery, applied once
    assert sync.run()["queued"] == 0  # the tracker knows what it just did
    # The retest still sees the problem: the platform reopens the issue.
    finding.status, finding.status_note = Finding.Status.OPEN, "A retest found it still there."
    finding.save()
    sync.run()
    assert tracker.issues[1]["state"] == "open"
    assert tracker.issues[1]["comments"][-1] == "Reopened: A retest found it still there."
    # Closed again; this time the retest verifies the fix and the platform says so.
    later = timezone.now() + timedelta(minutes=5)
    post_github(client, integration, _github_event(link, at=later), delivery="d-2")
    resolve(finding)
    link.refresh_from_db()
    assert not link.waits_for_retest  # the retest has spoken, before the tracker hears of it
    sync.run()
    assert tracker.issues[1]["state"] == "open"  # the fake keeps what the platform sent
    assert tracker.issues[1]["comments"][-1].startswith("Verified fixed")
    link.refresh_from_db()
    assert link.awaiting_verification is False


def test_closing_without_a_fix_or_reopening_never_fights_the_team(client, org, env, tracker):
    integration = ready(org, env, "github")
    first, second = make_finding(org), make_finding(org)
    sync.run()
    one, two = integration.links.order_by("pk")
    answer = post_github(client, integration, _github_event(one, reason="not_planned"))
    assert "closing a ticket does not accept a risk" in answer.json()["note"]
    first.refresh_from_db()
    assert first.status == Finding.Status.OPEN
    assert sync.run()["queued"] == 0
    post_github(client, integration, _github_event(two), delivery="d-2")
    reopened = _github_event(two, action="reopened", reason="reopened")
    reopened["issue"]["updated_at"] = (timezone.now() + timedelta(minutes=1)).isoformat()
    answer = post_github(client, integration, reopened, delivery="d-3")
    assert answer.json()["note"] == "The fix reported through the tracker was withdrawn."
    second.refresh_from_db()
    assert second.status == Finding.Status.OPEN
    assert second.status_note == "Reopened in Infrastructure (issue #2) by @dana-ops."
    # An older message, delivered late, changes nothing.
    stale = _github_event(two, at=timezone.now() - timedelta(days=1))
    answer = post_github(client, integration, stale, delivery="d-4")
    assert answer.json()["note"] == "Older than a change already applied."
    accepted = make_finding(org)
    sync.run()
    accepted.status = Finding.Status.RESOLVED
    accepted.save()
    link = integration.links.get(finding=accepted)
    answer = post_github(client, integration, _github_event(link), delivery="d-5")
    assert (
        answer.json()["note"] == "Nothing changes: the finding is already closed in the platform."
    )


def test_pings_and_other_events_are_recorded_and_ignored(client, org, env, tracker):
    integration = ready(org, env, "github")
    make_finding(org)
    sync.run()
    link = integration.links.get()
    answer = post_github(client, integration, {"zen": "hi"}, event="ping", delivery="p-1")
    assert answer.json()["outcome"] == "applied"
    labeled = _github_event(link, action="labeled")
    assert post_github(client, integration, labeled, delivery="p-2").json()["outcome"] == "ignored"
    other = _github_event(link, repository="acme-example/website")
    answer = post_github(client, integration, other, delivery="p-3")
    assert answer.json()["note"] == "Nothing to do."
    pushed = post_github(client, integration, {"ref": "main"}, event="push", delivery="p-4")
    assert pushed.json()["outcome"] == "ignored"
    unknown = {**_github_event(link), "issue": {"number": 999, "state_reason": "completed"}}
    answer = post_github(client, integration, unknown, delivery="p-5")
    assert answer.json()["note"] == "Not a ticket of the platform."
    integration.refresh_from_db()
    assert integration.receiving_at is not None
    assert InboundEvent.objects.filter(integration=integration).count() == 5


def test_the_endpoint_reads_nothing_it_cannot_trust(client, org, env, tracker, monkeypatch):
    integration = ready(org, env, "github")
    url = reverse("integration_hook", args=[integration.reference])
    body = b'{"zen": "hi"}'
    signed = {"X-Hub-Signature-256": _hub(body), "X-GitHub-Event": "ping"}

    def post(target=url, data=body, headers=signed):
        return client.post(target, data=data, content_type="application/json", headers=headers)

    assert post().status_code == 200
    assert post(headers={**signed, "X-Hub-Signature-256": _hub(body, "wrong")}).status_code == 403
    assert post(headers={"X-GitHub-Event": "ping"}).status_code == 403
    assert post(reverse("integration_hook", args=["NOSUCH22"])).status_code == 403
    assert client.get(url).status_code == 405
    bad = b"not json"
    assert post(data=bad, headers={**signed, "X-Hub-Signature-256": _hub(bad)}).status_code == 400
    monkeypatch.setattr(views, "MAX_INBOUND", 8)
    assert post().status_code == 413
    monkeypatch.setattr(views, "MAX_INBOUND", 512 * 1024)
    slack = ready(org, env, "slack")
    assert post(reverse("integration_hook", args=[slack.reference])).status_code == 403
    integration.enabled = False
    integration.save()
    assert post().status_code == 403
    integration.enabled = True
    integration.save()
    monkeypatch.delenv(secrets.name(integration, secrets.SECRET))
    assert post().status_code == 403  # no secret: nothing is accepted
    training_org = Organization.objects.create(name="Practice", slug="practice", is_training=True)
    practice = make(training_org)
    assert post(reverse("integration_hook", args=[practice.reference])).status_code == 403
    monkeypatch.setattr(views.ratelimit, "hit", lambda *args, **kwargs: False)
    assert post().status_code == 429


def test_jira_and_signed_webhooks_tell_the_platform_back(client, org, env, tracker):
    jira = ready(org, env, "jira")
    webhook = ready(org, env, "webhook")
    first, second = make_finding(org), make_finding(org)
    sync.run()
    key = jira.links.get(finding=first).remote_id

    def jira_event(category, resolution=None, *, items=None, project_key=None, event_id="j-1"):
        payload = {
            "timestamp": int(timezone.now().timestamp() * 1000),
            "webhookEvent": "jira:issue_updated",
            "user": {"displayName": "Dana Ops"},
            "issue": {
                "key": project_key or key,
                "fields": {
                    "status": {"name": "Done", "statusCategory": {"key": category}},
                    "resolution": {"name": resolution} if resolution else None,
                },
            },
            "changelog": {"items": items if items is not None else [{"field": "status"}]},
        }
        body = json.dumps(payload).encode()
        return client.post(
            reverse("integration_hook", args=[jira.reference]),
            data=body,
            content_type="application/json",
            headers={"X-Hub-Signature": _hub(body), "X-Atlassian-Webhook-Identifier": event_id},
        )

    answer = jira_event("done", "Won't Do")
    assert answer.json()["outcome"] == "applied"
    assert jira.links.get(finding=first).closed_by == TicketLink.ClosedBy.WITHOUT_FIX
    assert jira_event("done", items=[{"field": "assignee"}], event_id="j-2").json()["outcome"] == (
        "ignored"
    )
    assert jira_event("done", project_key="WEB-4", event_id="j-3").json()["outcome"] == "ignored"
    body = json.dumps({"webhookEvent": "comment_created"}).encode()
    created = client.post(
        reverse("integration_hook", args=[jira.reference]),
        data=body,
        content_type="application/json",
        headers={"X-Hub-Signature": _hub(body)},
    )
    assert created.json()["outcome"] == "ignored"

    task = webhook.links.get(finding=second).task_id
    secret = secrets.read(webhook, secrets.SECRET)

    def tell(status, *, sent_at=None, event_id="evt_1"):
        payload = {
            "id": event_id,
            "sent_at": (sent_at or timezone.now()).isoformat(),
            "task": task,
            "status": status,
            "by": "ops-bot",
        }
        body = json.dumps(payload).encode()
        return client.post(
            reverse("integration_hook", args=[webhook.reference]),
            data=body,
            content_type="application/json",
            headers={"X-Signature-256": _hub(body, secret)},
        )

    answer = tell("done")
    assert answer.json()["outcome"] == "applied"
    second.refresh_from_db()
    assert second.status == Finding.Status.MITIGATED
    assert tell("done", sent_at=timezone.now() - timedelta(hours=1), event_id="e2").status_code == (
        400
    )
    assert tell("archived", event_id="evt_3").json()["outcome"] == "ignored"
    body = json.dumps({"sent_at": timezone.now().isoformat()}).encode()
    no_id = client.post(
        reverse("integration_hook", args=[webhook.reference]),
        data=body,
        content_type="application/json",
        headers={"X-Signature-256": _hub(body, secret)},
    )
    assert no_id.json() == {"error": "The message has no id."}
    body = b"[1, 2]"
    listed = client.post(
        reverse("integration_hook", args=[webhook.reference]),
        data=body,
        content_type="application/json",
        headers={"X-Signature-256": _hub(body, secret)},
    )
    assert listed.status_code == 400


def test_a_jira_message_names_the_resolution_only_when_the_status_does_not(org):
    jira = make(org, "jira")

    def summary(status, resolution):
        payload = {
            "webhookEvent": "jira:issue_updated",
            "user": {"displayName": "Dana Ops"},
            "issue": {
                "key": "OPS-7",
                "fields": {
                    "status": {"name": status, "statusCategory": {"key": "done"}},
                    "resolution": {"name": resolution},
                },
            },
            "changelog": {"items": [{"field": "resolution"}]},
        }
        return kinds.of(jira).parse(jira, json.dumps(payload).encode(), {}).summary

    assert summary("Done", "Done") == "OPS-7 moved to Done by Dana Ops"
    assert summary("Closed", "Won't Do") == "OPS-7 moved to Closed (Won't Do) by Dana Ops"


def test_the_same_message_twice_at_once_is_applied_once(org, env, tracker, monkeypatch):
    integration = ready(org, env, "github")
    event = kinds.Event("github:dup", "ping", "hello")
    first, new = sync.receive(integration, event)
    assert new
    real = InboundEvent.objects.filter

    class Racing:
        def first(self):
            return None  # as if the other request had not committed yet

    def racing_filter(**kwargs):
        return Racing() if "event_id" in kwargs else real(**kwargs)

    monkeypatch.setattr(InboundEvent.objects, "filter", racing_filter)
    again, new = sync.receive(integration, event)
    assert (again.pk, new) == (first.pk, False)


# --- The pages ---------------------------------------------------------------------------------


def test_pages_show_the_setup_but_never_a_secret(client, org, env, tracker, member):
    viewer, _, _ = member(role=Membership.Role.VIEWER, org=org)
    integration = ready(org, env, "github")
    finding = make_finding(org)
    sync.run()
    client.force_login(viewer)
    overview = client.get(reverse("integrations:overview", args=[org.slug]))
    assert overview.status_code == 200
    assert b"Infrastructure" in overview.content
    assert b"Add an integration" not in overview.content
    page = client.get(reverse("integrations:detail", args=[org.slug, integration.pk]))
    text = page.content.decode()
    assert f"INTEGRATION_{integration.reference}_TOKEN" in text
    assert "github_pat_test" not in text
    assert SECRET not in text
    assert "It&#x27;s a Secret" not in text
    assert f"https://github.com/{REPOSITORY}/issues/1" in text
    assert "/hooks/integrations/" in text
    finding_page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk]))
    assert b"Tickets and chat" in finding_page.content
    assert b"Closed by the platform" not in finding_page.content
    assert client.post(reverse("integrations:add", args=[org.slug])).status_code == 403
    assert (
        client.post(reverse("integrations:send", args=[org.slug, integration.pk])).status_code
        == 403
    )


def test_an_administrator_adds_tests_changes_and_removes_an_integration(
    client, org, env, tracker, settings
):
    settings.PLATFORM_URL = "https://breakwater.example.com"
    client.force_login(org.user)
    bad = client.post(
        reverse("integrations:add", args=[org.slug]),
        {"kind": "github", "name": "Infra", "repository": "not a repository"},
    )
    assert bad.status_code == 400
    assert b"owner/name" in bad.content
    added = client.post(
        reverse("integrations:add", args=[org.slug]),
        {"kind": "github", "name": "Infra", "repository": REPOSITORY, "min_priority": URGENT},
    )
    integration = Integration.objects.get(organization=org)
    assert added.url == reverse("integrations:detail", args=[org.slug, integration.pk])
    detail = reverse("integrations:detail", args=[org.slug, integration.pk])
    page = client.get(detail).content.decode()
    assert "Missing in the environment" in page
    assert f"https://breakwater.example.com/hooks/integrations/{integration.reference}" in page
    assert "whsec_" in page  # a suggested secret, made for this visit
    tested = client.post(reverse("integrations:test", args=[org.slug, integration.pk]), follow=True)
    assert b"The test failed: Missing in the environment" in tested.content
    env(integration, token="github_pat_test")
    tested = client.post(reverse("integrations:test", args=[org.slug, integration.pk]), follow=True)
    assert b"The test passed. Reached acme-example/infrastructure" in tested.content
    integration.refresh_from_db()
    assert integration.verified_at is not None
    tracker.script = [(200, {"full_name": REPOSITORY, "has_issues": False})]
    tested = client.post(reverse("integrations:test", args=[org.slug, integration.pk]), follow=True)
    assert b"Issues are turned off in this repository." in tested.content
    make_finding(org)
    sent = client.post(reverse("integrations:send", args=[org.slug, integration.pk]), follow=True)
    assert b"Sending what changed" in sent.content
    assert integration.links.get().state == TicketLink.State.OPEN
    saved = client.post(
        reverse("integrations:update", args=[org.slug, integration.pk]),
        {"name": "Infra team", "repository": REPOSITORY, "min_priority": IMMEDIATE},
        follow=True,
    )
    assert b"Saved." in saved.content
    integration.refresh_from_db()
    assert (integration.name, integration.min_priority, integration.enabled) == (
        "Infra team",
        IMMEDIATE,
        False,
    )
    off = client.post(reverse("integrations:send", args=[org.slug, integration.pk]), follow=True)
    assert b"Nothing can be sent now" in off.content
    wrong = client.post(
        reverse("integrations:update", args=[org.slug, integration.pk]),
        {"name": "", "repository": REPOSITORY},
        follow=True,
    )
    assert b"Give it a name" in wrong.content
    integration.paused_reason = "GitHub answered 401"
    integration.save()
    resumed = client.post(
        reverse("integrations:resume", args=[org.slug, integration.pk]), follow=True
    )
    assert b"Nothing had failed" in resumed.content
    removed = client.post(
        reverse("integrations:remove", args=[org.slug, integration.pk]), follow=True
    )
    assert b"Its issues stay where they are" in removed.content
    assert not Integration.objects.filter(organization=org).exists()
    recorded = set(
        AuditEvent.objects.filter(action__startswith="integration.").values_list(
            "action", flat=True
        )
    )
    assert {
        "integration.created",
        "integration.tested",
        "integration.updated",
        "integration.resumed",
        "integration.removed",
    } <= recorded


def test_limits_on_buttons_and_sending_one_finding_from_its_page(
    client, org, env, tracker, monkeypatch
):
    integration = ready(org, env, "slack", min_priority=IMMEDIATE)
    finding = make_finding(org, PLANNED)
    client.force_login(org.user)
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk]))
    assert b"Below its threshold (Immediate)" in page.content
    url = reverse("integrations:send_finding", args=[org.slug, integration.pk, finding.pk])
    sent = client.post(url, follow=True)
    assert b"Sending it to #alerts." in sent.content
    assert tracker.sent("hooks.slack.com")
    again = client.post(url, follow=True)
    assert b"It is already in #alerts." in again.content
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk]))
    assert b"Posted" in page.content
    paused = make(org, "github", paused_reason="GitHub answered 401")
    queued = client.post(
        reverse("integrations:send_finding", args=[org.slug, paused.pk, finding.pk]), follow=True
    )
    assert b"It goes out when the integration can send." in queued.content
    monkeypatch.setattr(views.ratelimit, "hit", lambda *args, **kwargs: False)
    limited = client.post(
        reverse("integrations:test", args=[org.slug, integration.pk]), follow=True
    )
    assert b"Too many tests" in limited.content
    limited = client.post(
        reverse("integrations:send", args=[org.slug, integration.pk]), follow=True
    )
    assert b"Sent many times this hour" in limited.content


# --- Background jobs ---------------------------------------------------------------------------


def test_the_background_jobs_run_the_sync(org, env, tracker, settings):
    integration = ready(org, env, "github")
    make_finding(org)
    assert "integrations.sync" in {
        entry["task"] for entry in settings.CELERY_BEAT_SCHEDULE.values()
    }
    assert tasks.sync_one(integration.pk) == (
        "new 1, queued 0, quiet 0, sent 1, retry 0, failed 0, skipped 0"
    )
    assert tasks.sync_one(999_999) == "missing"
    assert tasks.sync_all().startswith("new 0")


# --- Training ----------------------------------------------------------------------------------


@pytest.fixture
def practice(member):
    user, organization, _ = member(role=Membership.Role.ADMIN, is_training=True)
    organization.user = user
    organization.network = verified_scope(organization, "192.0.2.0/24")
    organization.domain = verified_scope(organization, "example.com", kind=Scope.Kind.DOMAIN)
    return organization


def test_training_integrations_answer_from_recordings_and_never_send(practice, no_internet):
    github, jira = make(practice, "github"), make(practice, "jira")
    slack, teams = make(practice, "slack"), make(practice, "teams")
    webhook = make(practice, "webhook")
    finding = make_finding(practice, IMMEDIATE)
    for integration in (github, jira, slack, teams, webhook):
        assert services.check_connection(integration, user=practice.user)
    assert sync.run()["sent"] == 5
    assert github.links.get().remote_id == "101"
    assert jira.links.get().remote_id == "OPS-41"
    resolve(finding)
    assert sync.run()["sent"] == 5
    finding.status = Finding.Status.OPEN
    finding.save()
    assert sync.run()["sent"] == 5
    finding.priority, finding.priority_rank = URGENT, PRIORITY_RANK[URGENT]
    finding.save()
    assert sync.run()["sent"] == 3  # trackers and the webhook; chat hears only higher priorities
    for integration in (github, jira, webhook):
        link = integration.links.get()
        event, new = training.simulate(integration, "done", by="dana-ops", link=link)
        assert (event.outcome, new) == ("applied", True)
    finding.refresh_from_db()
    assert finding.status == Finding.Status.MITIGATED
    assert finding.retest_note.startswith("Training data")
    with pytest.raises(ValueError, match="cannot tell the platform"):
        training.simulate(slack, "done", by="x", link=slack.links.get())
    elsewhere = make(Organization.objects.create(name="Real", slug="real"))
    with pytest.raises(ValueError, match="Only a training integration"):
        training.simulate(elsewhere, "ping", by="x")
    pending = TicketLink.objects.create(
        integration=github, finding=make_finding(practice), task_id="BW-P"
    )
    with pytest.raises(ValueError, match="not been sent"):
        training.simulate(github, "done", by="x", link=pending)

    def answered(integration, method, url, body=None):
        return training.recorded_answer(integration, method, url, body).status

    assert answered(github, "DELETE", "https://api.github.com/x") == 404
    assert answered(jira, "GET", f"https://{jira.site}/rest/api/3/issue/OPS-9") == 404
    assert answered(jira, "GET", f"https://{jira.site}/rest/api/3/nothing", b"x") == 404
    assert no_internet == []


def test_the_training_story(make_user, no_internet):
    user = make_user(username="trainer")
    call_command("load_training_data", username="trainer", history=True)
    organization = Organization.objects.get(name=DEFAULT_NAMES["logistics"])
    github = Integration.objects.get(organization=organization, kind=Integration.Kind.GITHUB)
    slack = Integration.objects.get(organization=organization, kind=Integration.Kind.SLACK)
    sent = Finding.objects.filter(
        organization=organization,
        status__in=Finding.ACTIVE_STATUSES,
        priority_rank__gte=PRIORITY_RANK[URGENT],
    )
    assert github.links.count() == sent.count() > 10
    assert slack.links.count() == sent.filter(priority=IMMEDIATE).count()
    assert slack.deliveries.filter(attempts=2, status=Delivery.Status.SENT).count() == 1
    rdp = github.links.get(finding__fingerprint_id="rdp-remote-desktop")
    assert (rdp.closed_by, rdp.awaiting_verification) == ("done", True)
    assert rdp.finding.status == Finding.Status.MITIGATED
    assert rdp.finding.status_note == (
        f"Closed as done in {training.GITHUB_NAME} (issue #{rdp.remote_id}) by @dana-ops."
    )
    without = github.links.get(closed_by=TicketLink.ClosedBy.WITHOUT_FIX)
    assert without.finding.status == Finding.Status.OPEN
    assert list(github.events.order_by("received_at").values_list("outcome", flat=True)) == [
        "applied",
        "applied",
        "applied",
    ]
    assert not Delivery.objects.filter(status__in=["pending", "failed"]).exists()
    assert not training.record_training_integrations(organization, user)
    local_mode._add_integrations(user)
    assert Integration.objects.filter(organization=organization).count() == 2
    assert no_internet == []


def test_training_pages_simulate_the_tracker(client, practice):
    github = make(practice, "github")
    make_finding(practice, IMMEDIATE)
    sync.run()
    link = github.links.get()
    client.force_login(practice.user)
    detail = reverse("integrations:detail", args=[practice.slug, github.pk])
    page = client.get(detail).content.decode()
    assert "Pretend you work in GitHub" in page
    assert f'href="https://github.com/{REPOSITORY}' not in page  # no link out of training
    url = reverse("integrations:simulate", args=[practice.slug, github.pk])
    done = client.post(url, {"link": link.pk, "change": "done"}, follow=True)
    assert b"closed as completed by @" in done.content
    assert b"waits for a retest" in done.content
    bad = client.post(url, {"link": link.pk, "change": "delete"}, follow=True)
    assert b"Choose a ticket" in bad.content
    added = client.post(
        reverse("integrations:add", args=[practice.slug]),
        {"kind": "slack", "name": "#practice"},
        follow=True,
    )
    assert b"nothing is sent" in added.content
    real = Organization.objects.create(name="Real", slug="real-org")
    Membership.objects.create(user=practice.user, organization=real, role=Membership.Role.ADMIN)
    other = make(real)
    refused = client.post(
        reverse("integrations:simulate", args=[real.slug, other.pk]),
        {"link": 1, "change": "done"},
        follow=True,
    )
    assert b"Only training organizations" in refused.content


def test_old_messages_from_trackers_are_forgotten(org, env, settings):
    integration = ready(org, env, "github")
    InboundEvent.objects.create(
        integration=integration,
        event_id="github:old",
        summary="Issue #1 closed as completed by @dana-ops",
        outcome=InboundEvent.Outcome.APPLIED,
        received_at=timezone.now() - timedelta(days=200),
    )
    InboundEvent.objects.create(
        integration=integration,
        event_id="github:new",
        summary="GitHub says hello",
        outcome=InboundEvent.Outcome.APPLIED,
    )
    assert tasks.purge_events() == 1
    assert list(InboundEvent.objects.values_list("event_id", flat=True)) == ["github:new"]
    settings.INTEGRATION_EVENT_RETENTION_DAYS = 0
    assert sync.purge_events(now=timezone.now() + timedelta(days=1000)) == 0
    assert "purge-old-integration-events" in settings.CELERY_BEAT_SCHEDULE


def test_names_and_words_on_the_pages(org, env, tracker):
    integration = ready(org, env, "github")
    finding = make_finding(org, PLANNED, days=0)
    link = services.send_finding(integration, finding, user=org.user)
    delivery = link.deliveries.get()
    assert str(integration) == "Infrastructure"
    assert str(link) == link.task_id
    assert str(delivery) == f"Create {link.task_id}"
    delivery.reason = "still_present"
    assert delivery.reason_text == "still there after the fix"
    delivery.reason = "something_new"
    assert delivery.reason_text == "something new"
    event = InboundEvent.objects.create(
        integration=integration, event_id="x", summary="hello", outcome="ignored"
    )
    assert str(event) == "hello"
    assert content.deadline_text(content.task_for(link)) == "Planned findings have no deadline."
    assert integration.where == REPOSITORY
    assert make(org, "jira").where == "OPS on acme-example.atlassian.net"
    assert make(org, "webhook").where == WEBHOOK_URL
    assert make(org, "teams").ticket_noun == "message"


def test_simulations_have_limits_and_say_what_they_cannot_do(client, practice, monkeypatch):
    slack = make(practice, "slack")
    make_finding(practice, IMMEDIATE)
    sync.run()
    client.force_login(practice.user)
    url = reverse("integrations:simulate", args=[practice.slug, slack.pk])
    refused = client.post(url, {"link": slack.links.get().pk, "change": "done"}, follow=True)
    assert b"cannot tell the platform anything" in refused.content
    monkeypatch.setattr(views.ratelimit, "hit", lambda *args, **kwargs: False)
    limited = client.post(url, {"link": slack.links.get().pk, "change": "done"}, follow=True)
    assert b"Many simulations this hour" in limited.content
