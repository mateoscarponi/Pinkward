"""Where an integration's secrets live: in the environment only (ADR 0015, section 2).

Each integration has a reference the platform made when it was created, and its secrets are read
from variables named after it, such as ``INTEGRATION_7KQ2M9XD_TOKEN``. The names come from the
platform, never from a person, so no organization can point its integration at another one's
secret. They are read when needed and never stored, logged or shown.
"""

from __future__ import annotations

import os

# The parts of an integration's secrets, by name (never a value):
# TOKEN, GitHub's fine-grained token or Jira's API token; USER, the e-mail address of the Jira
# account the token belongs to; URL, the Slack or Teams webhook address, which carries its own
# token; SECRET, which signs messages both ways (the tracker's webhooks and the signed webhook).
TOKEN = "TOKEN"  # noqa: S105
USER = "USER"
URL = "URL"
SECRET = "SECRET"  # noqa: S105

# What each kind needs to send, and what it needs to receive.
TO_SEND = {
    "github": (TOKEN,),
    "jira": (USER, TOKEN),
    "slack": (URL,),
    "teams": (URL,),
    "webhook": (SECRET,),
}
TO_RECEIVE = {"github": (SECRET,), "jira": (SECRET,), "webhook": (SECRET,)}


def name(integration, part: str) -> str:
    return f"INTEGRATION_{integration.reference}_{part}"


def read(integration, part: str) -> str:
    return os.environ.get(name(integration, part), "").strip()


def missing(integration, *, receiving: bool = False) -> list[str]:
    """The environment variables an integration still needs, by name."""
    parts = (TO_RECEIVE if receiving else TO_SEND).get(integration.kind, ())
    return [name(integration, part) for part in parts if not read(integration, part)]


def configured(integration) -> bool:
    return not missing(integration)


def can_receive(integration) -> bool:
    return integration.receives and not missing(integration, receiving=True)


def needed(integration) -> list[dict]:
    """Every variable of the integration, what it holds and whether it is set (never its value)."""
    meaning = {
        ("github", TOKEN): "A fine-grained token with read and write access to issues of the "
        "repository, and nothing else.",
        ("github", SECRET): "The secret you type in the repository's webhook, so the platform "
        "knows a message really comes from GitHub.",
        ("jira", USER): "The e-mail address of the Jira account the token belongs to.",
        ("jira", TOKEN): "An API token of that account, which can create, comment on and "
        "transition issues in the project.",
        ("jira", SECRET): "The secret of the Jira webhook, so the platform knows a message "
        "really comes from your site.",
        ("slack", URL): "The incoming webhook address Slack gives you. It holds its own token.",
        ("teams", URL): "The address of the workflow's webhook. It holds its own signature.",
        ("webhook", SECRET): "Signs every message both ways. Use a long random value, such as the "
        "one suggested on this page.",
    }
    parts = TO_SEND.get(integration.kind, ()) + TO_RECEIVE.get(integration.kind, ())
    rows, seen = [], set()
    for part in parts:
        if part in seen:
            continue
        seen.add(part)
        rows.append(
            {
                "name": name(integration, part),
                "meaning": meaning[(integration.kind, part)],
                "set": bool(read(integration, part)),
                "for_receiving": part in TO_RECEIVE.get(integration.kind, ())
                and part not in TO_SEND.get(integration.kind, ()),
            }
        )
    return rows
