"""The five kinds of integration (ADR 0015): how each one creates, updates, closes and reopens a
ticket or posts a message, and how it reads a signed message back.

Trackers are told through their REST APIs (R14.1, R14.3); chat through incoming webhooks (R14.4,
R14.5); a signed webhook gets one event per change, signed as Standard Webhooks describe (R14.6).
Messages from trackers are checked with the drill webhook's own HMAC check before they are read.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
import urllib.parse
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from django.utils import timezone

from drills.services import verify_signature

from . import content, secrets, transport
from .models import Delivery, Integration
from .transport import Refused

GITHUB_API = "https://api.github.com"
GITHUB_VERSION = "2026-03-10"  # the REST API version these calls were checked against (R14.1)
LOOKUP_PAGE = 50
JIRA_KEY = re.compile(r"[A-Z][A-Z0-9_]{0,19}-[0-9]{1,10}")
REPLAY_WINDOW = timedelta(minutes=15)
# Jira resolutions that close an issue without fixing anything.
WITHOUT_FIX = frozenset({"won't do", "won't fix", "duplicate", "cannot reproduce", "declined"})

Action = Delivery.Action


class BadMessage(ValueError):
    """A signed message that cannot be read: not JSON, a field missing, too old."""


@dataclass
class Event:
    """What a tracker said, in the platform's words. ``change``: done, without_fix, open, ping,
    or other (nothing to do)."""

    event_id: str
    change: str
    summary: str
    ticket: str = ""
    by: str = ""
    at: datetime | None = None


def signed(secret: str, body: bytes, header: str) -> bool:
    """The drill webhook's check (``sha256=`` and the HMAC-SHA256 of the body, compared in
    constant time), refused outright without a secret. GitHub and Jira sign the same way."""
    header = header or ""
    # compare_digest refuses text that is not ASCII; such a header is simply wrong.
    return bool(secret) and header.isascii() and verify_signature(secret, body, header)


def _iso(value) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _load(body: bytes) -> dict:
    try:
        data = json.loads(body)
    except ValueError:
        raise BadMessage("The message is not JSON.") from None
    if not isinstance(data, dict):
        raise BadMessage("The message is not a JSON object.")
    return data


def _fallback_id(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()[:40]


class Kind:
    service = ""

    def test(self, integration) -> str:  # pragma: no cover - every kind overrides it
        raise NotImplementedError

    def perform(self, delivery, link) -> dict:  # pragma: no cover
        raise NotImplementedError

    def verify(self, integration, body: bytes, headers) -> bool:
        return False

    def parse(self, integration, body: bytes, headers) -> Event:  # pragma: no cover
        raise BadMessage("This kind receives nothing.")


# --- GitHub Issues ------------------------------------------------------------------------------


class GitHub(Kind):
    service = "GitHub"

    def _headers(self, integration) -> dict:
        return {
            "Authorization": f"Bearer {secrets.read(integration, secrets.TOKEN)}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": GITHUB_VERSION,
        }

    def call(self, integration, method, path, payload=None, *, missing_is_whole=True):
        return transport.send(
            integration,
            method,
            f"{GITHUB_API}/repos/{integration.repository}{path}",
            payload=payload,
            headers=self._headers(integration),
            service=self.service,
            missing_is_whole=missing_is_whole,
        )

    def test(self, integration) -> str:
        data = self.call(integration, "GET", "").json() or {}
        if data.get("has_issues") is False:
            raise Refused("Issues are turned off in this repository.", whole=True)
        return f"Reached {data.get('full_name') or integration.repository}, where issues are on."

    def perform(self, delivery, link) -> dict:
        integration = link.integration
        if delivery.action == Action.OPEN:
            existing = self._find(link) if delivery.attempts else None
            if existing is None:
                task = content.task_for(link)
                existing = (
                    self.call(
                        integration,
                        "POST",
                        "/issues",
                        {
                            "title": task.title,
                            "body": content.markdown(task),
                            "labels": ["breakwater"],
                        },
                    ).json()
                    or {}
                )
            number = str(existing.get("number", ""))
            if not number.isdigit():
                raise Refused("GitHub did not say which issue it created.")
            # The address is built here, never taken from the answer: it becomes a link.
            url = f"https://github.com/{integration.repository}/issues/{number}"
            return {"remote_id": number, "remote_url": url}
        issue = f"/issues/{link.remote_id}"
        reason = delivery.reason
        if delivery.action == Action.UPDATE:
            task = content.task_for(link)
            # Title and text only: sending labels would replace the ones the team added.
            self.call(
                integration,
                "PATCH",
                issue,
                {"title": task.title, "body": content.markdown(task)},
                missing_is_whole=False,
            )
            if reason == "priority":
                self.comment(link, content.note(link, reason))
        elif delivery.action in (Action.CLOSE, Action.REOPEN):
            if delivery.action == Action.CLOSE:
                change = {
                    "state": "closed",
                    "state_reason": "completed" if reason == "verified" else "not_planned",
                }
            else:
                change = {"state": "open", "state_reason": "reopened"}
            self.call(integration, "PATCH", issue, change, missing_is_whole=False)
            self.comment(link, content.note(link, reason))
        else:
            self.comment(link, content.note(link, reason))
        return {}

    def comment(self, link, text: str) -> None:
        self.call(
            link.integration,
            "POST",
            f"/issues/{link.remote_id}/comments",
            {"body": text},
            missing_is_whole=False,
        )

    def _find(self, link) -> dict | None:
        """An issue this task already made: a create that timed out may still have worked."""
        query = urllib.parse.urlencode(
            {"state": "all", "sort": "created", "direction": "desc", "per_page": LOOKUP_PAGE}
        )
        issues = self.call(link.integration, "GET", f"/issues?{query}").json() or []
        marker = f"{content.MARKER}: {link.task_id} "
        for issue in issues if isinstance(issues, list) else []:
            text = (issue.get("body") or "") + " "
            if marker in text and "pull_request" not in issue:
                return issue
        return None

    def verify(self, integration, body, headers) -> bool:
        secret = secrets.read(integration, secrets.SECRET)
        return signed(secret, body, headers.get("X-Hub-Signature-256", ""))

    def parse(self, integration, body, headers) -> Event:
        data = _load(body)
        name = headers.get("X-GitHub-Event", "")
        event_id = "github:" + (headers.get("X-GitHub-Delivery", "") or _fallback_id(body))[:100]
        if name == "ping":
            return Event(event_id, "ping", "GitHub says hello: its webhook reaches the platform.")
        if name != "issues":
            return Event(event_id, "other", f"A GitHub {name or 'unnamed'} event")
        repository = str((data.get("repository") or {}).get("full_name", ""))
        if repository.lower() != integration.repository.lower():
            return Event(event_id, "other", f"An issue of another repository ({repository[:100]})")
        issue = data.get("issue") or {}
        number = str(issue.get("number", ""))
        by = str((data.get("sender") or {}).get("login", "") or "someone")[:80]
        action = str(data.get("action", ""))
        if action == "closed":
            reason = str(issue.get("state_reason") or "completed")
            change = "done" if reason == "completed" else "without_fix"
            summary = f"Issue #{number} closed as {reason.replace('_', ' ')} by @{by}"
        elif action == "reopened":
            change, summary = "open", f"Issue #{number} reopened by @{by}"
        else:
            change, summary = "other", f"Issue #{number} {action[:40]} by @{by}"
        return Event(event_id, change, summary, number, f"@{by}", _iso(issue.get("updated_at")))


# --- Jira Cloud ---------------------------------------------------------------------------------


class Jira(Kind):
    service = "Jira"

    def _headers(self, integration) -> dict:
        pair = (
            f"{secrets.read(integration, secrets.USER)}:{secrets.read(integration, secrets.TOKEN)}"
        )
        return {"Authorization": "Basic " + base64.b64encode(pair.encode()).decode("ascii")}

    def call(self, integration, method, path, payload=None, *, missing_is_whole=True):
        return transport.send(
            integration,
            method,
            f"https://{integration.site}/rest/api/3{path}",
            payload=payload,
            headers=self._headers(integration),
            service=self.service,
            missing_is_whole=missing_is_whole,
        )

    @staticmethod
    def label(link) -> str:
        return link.task_id.lower()

    def test(self, integration) -> str:
        me = self.call(integration, "GET", "/myself").json() or {}
        project = urllib.parse.quote(integration.project, safe="")
        found = self.call(integration, "GET", f"/project/{project}").json() or {}
        who = me.get("displayName") or "the account of the token"
        return f"Reached project {found.get('key') or integration.project} as {who}."

    def perform(self, delivery, link) -> dict:
        integration = link.integration
        if delivery.action == Action.OPEN:
            key = self._find(link) if delivery.attempts else None
            if key is None:
                task = content.task_for(link)
                fields = {
                    "project": {"key": integration.project},
                    "issuetype": {"name": integration.issue_type or "Task"},
                    "summary": task.title,
                    "description": content.adf(task),
                    "labels": ["breakwater", self.label(link)],
                }
                key = (
                    self.call(integration, "POST", "/issue", {"fields": fields}).json() or {}
                ).get("key")
            if not key or not JIRA_KEY.fullmatch(str(key)):
                raise Refused("Jira did not say which issue it created.")
            return {"remote_id": key, "remote_url": f"https://{integration.site}/browse/{key}"}
        issue = "/issue/" + urllib.parse.quote(link.remote_id, safe="")
        reason = delivery.reason
        if delivery.action == Action.UPDATE:
            task = content.task_for(link)
            self.call(
                integration,
                "PUT",
                issue,
                {"fields": {"summary": task.title, "description": content.adf(task)}},
                missing_is_whole=False,
            )
            if reason == "priority":
                self.comment(link, content.note(link, reason))
        elif delivery.action == Action.CLOSE:
            self.move(link, ("done",))
            self.comment(link, content.note(link, reason))
        elif delivery.action == Action.REOPEN:
            self.move(link, ("new", "indeterminate"))
            self.comment(link, content.note(link, reason))
        else:
            self.comment(link, content.note(link, reason))
        return {}

    def comment(self, link, text: str) -> None:
        issue = "/issue/" + urllib.parse.quote(link.remote_id, safe="")
        self.call(
            link.integration,
            "POST",
            f"{issue}/comment",
            {"body": content.adf_text(text)},
            missing_is_whole=False,
        )

    def move(self, link, categories: tuple[str, ...]) -> None:
        """Through the first transition the workflow offers to a status of ``categories`` (done;
        or to do, then in progress), unless the issue is already there: a retry stays safe."""
        issue = "/issue/" + urllib.parse.quote(link.remote_id, safe="")
        integration = link.integration
        now = self.call(integration, "GET", f"{issue}?fields=status", missing_is_whole=False).json()
        status = ((now or {}).get("fields") or {}).get("status") or {}
        if (status.get("statusCategory") or {}).get("key") in categories:
            return
        offered = (
            self.call(integration, "GET", f"{issue}/transitions", missing_is_whole=False).json()
            or {}
        )
        transitions = offered.get("transitions") or []
        for category in categories:
            for transition in transitions:
                target = ((transition.get("to") or {}).get("statusCategory") or {}).get("key")
                if target == category and transition.get("id") is not None:
                    self.call(
                        integration,
                        "POST",
                        f"{issue}/transitions",
                        {"transition": {"id": str(transition["id"])}},
                        missing_is_whole=False,
                    )
                    return
        where = "a done status" if "done" in categories else "a to-do status"
        raise Refused(f"Jira offers no way to move {link.remote_id} to {where}; move it by hand.")

    def _find(self, link) -> str | None:
        """An issue this task already made, by its label: a create that timed out may still
        have worked. Jira's search can lag a few seconds; retries come minutes apart (R14.3)."""
        query = urllib.parse.urlencode(
            {"jql": f'labels = "{self.label(link)}"', "fields": "status", "maxResults": "1"}
        )
        found = self.call(link.integration, "GET", f"/search/jql?{query}").json() or {}
        issues = found.get("issues") or []
        return str(issues[0].get("key")) if issues and issues[0].get("key") else None

    def verify(self, integration, body, headers) -> bool:
        secret = secrets.read(integration, secrets.SECRET)
        # Jira writes "method=signature" (WebSub); only sha256 is accepted (R14.3).
        return signed(secret, body, headers.get("X-Hub-Signature", ""))

    def parse(self, integration, body, headers) -> Event:
        data = _load(body)
        event_id = (
            "jira:"
            + (headers.get("X-Atlassian-Webhook-Identifier", "") or _fallback_id(body))[:100]
        )
        issue = data.get("issue") or {}
        key = str(issue.get("key", ""))
        if data.get("webhookEvent") != "jira:issue_updated":
            return Event(event_id, "other", f"A Jira {str(data.get('webhookEvent'))[:60]} event")
        if not key.upper().startswith(f"{integration.project.upper()}-"):
            return Event(event_id, "other", f"An issue of another project ({key[:40]})")
        items = (data.get("changelog") or {}).get("items") or []
        if not any(item.get("field") in ("status", "resolution") for item in items):
            return Event(event_id, "other", f"{key} changed, but not its status")
        fields = issue.get("fields") or {}
        status = fields.get("status") or {}
        category = (status.get("statusCategory") or {}).get("key")
        resolution = str((fields.get("resolution") or {}).get("name") or "")
        by = str((data.get("user") or {}).get("displayName") or "someone")[:80]
        if category == "done":
            change = "without_fix" if resolution.lower() in WITHOUT_FIX else "done"
        else:
            change = "open"
        moved = str(status.get("name") or "another status")[:60]
        # The resolution is worth saying only when the status name does not already say it.
        said = resolution and resolution.lower() != moved.lower()
        summary = f"{key} moved to {moved}" + (f" ({resolution[:40]})" if said else "")
        at = None
        if isinstance(data.get("timestamp"), int | float):
            at = datetime.fromtimestamp(data["timestamp"] / 1000, tz=UTC)
        return Event(event_id, change, f"{summary} by {by}", key, by, at)


# --- Chat ---------------------------------------------------------------------------------------


class Chat(Kind):
    render = staticmethod(content.slack)

    def post(self, integration, payload) -> None:
        transport.send(
            integration,
            "POST",
            secrets.read(integration, secrets.URL),
            payload=payload,
            service=self.service,
        )

    def test(self, integration) -> str:
        self.post(integration, self.render(_test_task(integration), action="test"))
        return "Posted a test message to the channel."

    def perform(self, delivery, link) -> dict:
        task = content.task_for(link)
        note = content.note(link, delivery.reason) if delivery.action != Action.OPEN else ""
        self.post(
            link.integration,
            self.render(task, action=delivery.action, reason=delivery.reason, note_text=note),
        )
        return {}


class Slack(Chat):
    service = "Slack"
    render = staticmethod(content.slack)


class Teams(Chat):
    service = "Teams"
    render = staticmethod(content.teams)


def _test_task(integration) -> content.Task:
    threshold = integration.get_min_priority_display()
    return content.Task(
        task_id=f"BW-{integration.reference}-TEST",
        title=f"This channel receives the findings of {integration.organization.name} that are "
        f"{threshold} or more urgent.",
        priority=threshold,
        priority_value=integration.min_priority,
        status="Test",
        status_value="test",
        due="",
        link="",
        full=False,
    )


# --- Signed webhook -----------------------------------------------------------------------------


def standard_signature(secret: str, message_id: str, timestamp: str, body: bytes) -> str:
    """Standard Webhooks' v1 signature: HMAC-SHA256 of ``id.timestamp.body``, base64 (R14.6).
    A ``whsec_`` secret is base64; its decoded bytes are the key."""
    if secret.startswith("whsec_"):
        try:
            key = base64.b64decode(secret.removeprefix("whsec_"), validate=True)
        except ValueError:
            key = secret.encode()
    else:
        key = secret.encode()
    signed_content = f"{message_id}.{timestamp}.".encode() + body
    return base64.b64encode(hmac.new(key, signed_content, hashlib.sha256).digest()).decode()


class Webhook(Kind):
    service = "The webhook"

    def post(self, integration, payload: dict, message_id: str) -> None:
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        stamp = str(int(time.time()))
        signature = standard_signature(
            secrets.read(integration, secrets.SECRET), message_id, stamp, body
        )
        transport.send(
            integration,
            "POST",
            integration.url,
            data=body,
            headers={
                "webhook-id": message_id,
                "webhook-timestamp": stamp,
                "webhook-signature": f"v1,{signature}",
            },
            service=self.service,
        )

    def test(self, integration) -> str:
        payload = content.event(None, action="test", organization=integration.organization)
        self.post(integration, payload, f"msg_bwtest{int(time.time())}")
        return "The webhook accepted a signed test event (ping)."

    def perform(self, delivery, link) -> dict:
        note = content.note(link, delivery.reason) if delivery.action != Action.OPEN else ""
        payload = content.event(
            link, action=delivery.action, reason=delivery.reason, note_text=note
        )
        # The same identifier on every try, so the receiver can drop repeats (R14.6).
        self.post(link.integration, payload, f"msg_bw{delivery.pk}")
        return {}

    def verify(self, integration, body, headers) -> bool:
        secret = secrets.read(integration, secrets.SECRET)
        return signed(secret, body, headers.get("X-Signature-256", ""))

    def parse(self, integration, body, headers) -> Event:
        data = _load(body)
        event_id = str(data.get("id") or "").strip()[:100]
        if not event_id:
            raise BadMessage("The message has no id.")
        sent_at = _iso(data.get("sent_at"))
        if sent_at is None or abs(timezone.now() - sent_at) > REPLAY_WINDOW:
            raise BadMessage("sent_at is missing or more than 15 minutes away from now.")
        task = str(data.get("task") or "")[:40]
        status = str(data.get("status") or "")
        change = {"done": "done", "wont_fix": "without_fix", "open": "open"}.get(status, "other")
        by = str(data.get("by") or "someone")[:80]
        summary = f"Task {task} marked {status[:20] or 'unknown'} by {by}"
        return Event(f"webhook:{event_id}", change, summary, task, by, sent_at)


KINDS: dict[str, Kind] = {
    Integration.Kind.GITHUB: GitHub(),
    Integration.Kind.JIRA: Jira(),
    Integration.Kind.SLACK: Slack(),
    Integration.Kind.TEAMS: Teams(),
    Integration.Kind.WEBHOOK: Webhook(),
}


def of(integration) -> Kind:
    return KINDS[integration.kind]
