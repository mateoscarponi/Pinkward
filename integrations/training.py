"""Recorded answers, simulated trackers and a short story for the training organizations (ADR 0015,
section 7).

A training integration never sends anything. Each request gets an answer recorded in
``recordings/answers.json``, in the shapes GitHub, Jira, Slack and Teams answer with (R14.1 to
R14.5); a signed webhook answers 200. What a tracker sends back when someone closes or reopens a
ticket is simulated from ``recordings/events.json`` and read by the same parser as a real message.
No signature is checked there: the simulation is a button for signed-in members of a training
organization, never the public endpoint, which refuses training integrations.

The story of Saltmarsh Logistics: two days ago an administrator sent the Urgent and Immediate
findings to the infrastructure team's GitHub repository, with everything needed to fix them, and
the Immediate ones to the #security-alerts channel in Slack, briefly. Slack was busy and took one
message on the second try. A day later dana-ops closed the Remote Desktop issue as completed, so
that finding waits for a retest, and sam-netops closed another as not planned, which changes
nothing in the platform. Press Retest on the Remote Desktop finding to see the rest.
"""

from __future__ import annotations

import json
import re
import secrets as system_random
import urllib.parse
import uuid
from datetime import timedelta
from functools import cache
from pathlib import Path

from django.utils import timezone

from remediation.models import Finding

from . import kinds, sync, transport
from .models import Integration, TicketLink

RECORDINGS = Path(__file__).resolve().parent / "recordings"
REPOSITORY = "saltmarsh-example/infrastructure"
GITHUB_NAME = "Infrastructure issues"
SLACK_NAME = "#security-alerts"
FIRST_ISSUE = 100  # recorded GitHub issues are numbered from 101
FIRST_KEY = 40  # and recorded Jira issues from 41
TRACKER_PEOPLE = ("dana-ops", "sam-netops")

# What a person can do to a ticket in the simulated tracker, in the words of the page.
CHANGES = {
    "done": "Close it as done",
    "without_fix": "Close it without a fix",
    "open": "Reopen it",
}

# Integrations whose next request the recording answers "busy" (503), once: the story's retry.
_BUSY_NEXT: set[int] = set()
_PLACEHOLDER = re.compile(r"\{(\w+)\}")


@cache
def _recorded(name: str) -> dict:
    return json.loads((RECORDINGS / f"{name}.json").read_text(encoding="utf-8"))


def _fill(value, values: dict):
    """``value`` with each ``{name}`` replaced. A value that is only ``{name}`` takes its type."""
    if isinstance(value, str):
        whole = _PLACEHOLDER.fullmatch(value)
        if whole and whole.group(1) in values:
            return values[whole.group(1)]
        return _PLACEHOLDER.sub(
            lambda match: (
                str(values[match.group(1)]) if match.group(1) in values else match.group(0)
            ),
            value,
        )
    if isinstance(value, list):
        return [_fill(item, values) for item in value]
    if isinstance(value, dict):
        return {key: _fill(item, values) for key, item in value.items()}
    return value


def _answer(recorded: dict, values: dict | None = None) -> transport.Answer:
    values = values or {}
    body = _fill(recorded.get("body"), values)
    if body is None:
        data = b""
    elif isinstance(body, str):
        data = body.encode("utf-8")
    else:
        data = json.dumps(body).encode("utf-8")
    return transport.Answer(recorded["status"], data, _fill(recorded.get("headers") or {}, values))


def _stamp(moment) -> str:
    return moment.isoformat(timespec="seconds").replace("+00:00", "Z")


def _sent(integration) -> int:
    return integration.links.exclude(remote_id="").count()


def recorded_answer(integration, method: str, url: str, body: bytes | None) -> transport.Answer:
    """What the service of ``integration`` would answer to ``method`` ``url``."""
    answers = _recorded("answers")
    if integration.pk in _BUSY_NEXT:
        _BUSY_NEXT.discard(integration.pk)
        return _answer(answers["busy"])
    try:
        sent = json.loads(body) if body else {}
    except ValueError:
        sent = {}
    path = urllib.parse.urlsplit(url).path
    now = _stamp(timezone.now())
    if integration.kind == Integration.Kind.GITHUB:
        return _github(integration, method, path, sent if isinstance(sent, dict) else {}, now)
    if integration.kind == Integration.Kind.JIRA:
        return _jira(integration, method, path, now)
    return _answer(answers[integration.kind]["posted"])


def _github(integration, method: str, path: str, sent: dict, now: str) -> transport.Answer:
    answers = _recorded("answers")["github"]
    values = {
        "repository": integration.repository,
        "name": integration.repository.rpartition("/")[2],
        "now": now,
    }
    base = f"/repos/{integration.repository}"
    rest = path[len(base) :] if path.startswith(base) else None
    if rest in ("", "/") and method == "GET":
        open_issues = integration.links.filter(state=TicketLink.State.OPEN).count()
        return _answer(answers["repository"], {**values, "open": open_issues})
    if rest == "/issues" and method == "GET":
        return _answer(answers["issues"], values)
    if rest == "/issues" and method == "POST":
        number = FIRST_ISSUE + _sent(integration) + 1
        title = str(sent.get("title", ""))
        return _answer(
            answers["issue"], {**values, "number": number, "id": 3_000_000 + number, "title": title}
        )
    match = re.fullmatch(r"/issues/(\d+)(/comments)?", rest or "")
    if match:
        values["number"] = int(match.group(1))
        if match.group(2) and method == "POST":
            comment = 4_000_000_000 + system_random.randbelow(100_000_000)
            return _answer(answers["comment"], {**values, "id": comment})
        if not match.group(2) and method == "PATCH":
            changed = {
                "state": str(sent.get("state") or "open"),
                "state_reason": sent.get("state_reason"),
            }
            return _answer(answers["issue_changed"], {**values, **changed})
    return _answer(answers["not_found"], values)


def _jira(integration, method: str, path: str, now: str) -> transport.Answer:
    answers = _recorded("answers")["jira"]
    values = {"site": integration.site, "project": integration.project, "now": now}
    rest = path.removeprefix("/rest/api/3")
    if method == "GET" and rest == "/myself":
        return _answer(answers["myself"], values)
    if method == "GET" and rest == f"/project/{integration.project}":
        return _answer(answers["project"], values)
    if method == "GET" and rest == "/search/jql":
        return _answer(answers["search"], values)
    if method == "POST" and rest == "/issue":
        number = FIRST_KEY + _sent(integration) + 1
        key = f"{integration.project}-{number}"
        return _answer(answers["created"], {**values, "id": str(10_000 + number), "key": key})
    match = re.fullmatch(r"/issue/([A-Z][A-Z0-9_]*-\d+)(/transitions|/comment)?", rest)
    link = integration.links.filter(remote_id=match.group(1)).first() if match else None
    if link is None:
        return _answer(answers["not_found"], values)
    key, tail = match.groups()
    values.update(key=key, id=str(10_000 + int(key.rpartition("-")[2])))
    if tail is None and method == "GET":
        done = link.state == TicketLink.State.CLOSED
        status = (
            {"status": "Done", "category": "done"}
            if done
            else {"status": "To Do", "category": "new"}
        )
        return _answer(answers["status"], {**values, **status})
    if tail == "/transitions" and method == "GET":
        return _answer(answers["transitions"], values)
    if tail == "/comment" and method == "POST":
        comment = str(20_000 + system_random.randbelow(1_000_000))
        return _answer(answers["comment"], {**values, "id": comment})
    if (tail is None and method == "PUT") or (tail == "/transitions" and method == "POST"):
        return _answer(answers["no_content"], values)
    return _answer(answers["not_found"], values)


# --- What a tracker would send back -------------------------------------------------------------


def simulate(integration, change: str, *, by: str, link=None, at=None):
    """What the tracker would send when ``by`` makes ``change`` (done, without_fix, open, or ping)
    to ``link``'s ticket, read by the same parser as a real message and applied once. Returns the
    recorded event and whether it was new. Only for training integrations."""
    if not integration.organization.is_training:
        raise ValueError("Only a training integration simulates its tracker.")
    if not integration.receives:
        raise ValueError(f"{integration.get_kind_display()} cannot tell the platform anything.")
    if change != "ping" and (
        link is None
        or link.state == TicketLink.State.PENDING
        or (integration.is_tracker and not link.remote_id)
    ):
        raise ValueError("That ticket has not been sent yet.")
    at = at or timezone.now()
    body, headers = _message(integration, change, by=by, link=link, at=at)
    event = kinds.of(integration).parse(integration, body, headers)
    return sync.receive(integration, event, now=at)


def _message(integration, change: str, *, by: str, link, at) -> tuple[bytes, dict]:
    events = _recorded("events")
    stamp = _stamp(at)
    values: dict = {"delivery": str(uuid.uuid4()), "by": by, "at": stamp}
    if integration.kind == Integration.Kind.GITHUB:
        values["repository"] = integration.repository
        if change == "ping":
            recorded = events["github"]["ping"]
        else:
            recorded = events["github"]["issue"]
            closed = change != "open"
            values.update(
                number=int(link.remote_id),
                title=link.finding.title,
                action="closed" if closed else "reopened",
                state="closed" if closed else "open",
                state_reason={"done": "completed", "without_fix": "not_planned"}.get(
                    change, "reopened"
                ),
                closed_at=stamp if closed else None,
            )
    elif integration.kind == Integration.Kind.JIRA:
        recorded = events["jira"]["issue"]
        moved = {
            "done": ("Done", "done", {"name": "Done"}),
            "without_fix": ("Done", "done", {"name": "Won't Do"}),
        }.get(change, ("To Do", "new", None))
        values.update(
            delivery=str(system_random.randbelow(10**9)),
            timestamp=int(at.timestamp() * 1000),
            key=link.remote_id,
            title=link.finding.title,
            status=moved[0],
            category=moved[1],
            resolution=moved[2],
            was="Done" if change == "open" else "In Progress",
        )
    else:
        recorded = events["webhook"]["task"]
        values.update(
            delivery=f"evt_{system_random.token_hex(8)}",
            task=link.task_id,
            status={"done": "done", "without_fix": "wont_fix"}.get(change, "open"),
        )
    body = json.dumps(_fill(recorded["body"], values)).encode("utf-8")
    return body, _fill(recorded["headers"], values)


# --- The story ----------------------------------------------------------------------------------


def _first_link(integration, prefix: str):
    return (
        integration.links.filter(
            finding__fingerprint_id__startswith=prefix,
            finding__status=Finding.Status.OPEN,
            state=TicketLink.State.OPEN,
        )
        .order_by("pk")
        .first()
    )


def record_training_integrations(organization, user=None) -> bool:
    """Connect the recorded repository and channel and play two days of their story, once.
    Returns False if the organization already has an integration."""
    if Integration.objects.filter(organization=organization).exists():
        return False
    start = timezone.now() - timedelta(days=2)
    github = Integration.objects.create(
        organization=organization,
        kind=Integration.Kind.GITHUB,
        name=GITHUB_NAME,
        repository=REPOSITORY,
        min_priority=Finding.Priority.URGENT,
        detail=Integration.Detail.FULL,
        verified_at=start,
        created_by=user,
    )
    slack = Integration.objects.create(
        organization=organization,
        kind=Integration.Kind.SLACK,
        name=SLACK_NAME,
        min_priority=Finding.Priority.IMMEDIATE,
        detail=Integration.Detail.BRIEF,
        verified_at=start,
        created_by=user,
    )
    dana, sam = TRACKER_PEOPLE
    simulate(github, "ping", by=dana, at=start)  # GitHub says hello when a webhook is added
    sync.run(now=start, integration=github)
    _BUSY_NEXT.add(slack.pk)
    sync.run(now=start, integration=slack)
    sync.run(now=start + timedelta(minutes=3), integration=slack)
    fixed = _first_link(github, "rdp-remote-desktop")
    if fixed is not None:
        simulate(github, "done", by=dana, link=fixed, at=start + timedelta(days=1))
    known = _first_link(github, "change:not-in-inventory")
    if known is not None:
        simulate(github, "without_fix", by=sam, link=known, at=start + timedelta(days=1, hours=2))
    later = start + timedelta(days=1, hours=3)
    sync.run(now=later, integration=github)
    sync.run(now=later, integration=slack)
    return True
