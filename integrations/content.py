"""What a ticket, a chat message or a webhook event says about a finding (ADR 0015, section 1).

Everything is written when the message is sent, from the finding as it is then. A "brief"
integration sends only the title, the priority, the deadline and a link back: no address, no
reasons, no plan, for channels many people read.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from django.conf import settings
from django.urls import reverse
from django.utils import timezone

from remediation.models import Finding

MARKER = "pinkward-task"
TITLE_LENGTH = 250  # GitHub takes 256 characters, Jira 255


@dataclass
class Task:
    task_id: str
    title: str
    priority: str
    priority_value: str
    status: str
    status_value: str
    due: str
    link: str
    full: bool
    where: str = ""
    reasons: list[str] = field(default_factory=list)
    steps: list[str] = field(default_factory=list)


def finding_link(finding) -> str:
    """The finding's page, when the platform knows its own public address (PLATFORM_URL)."""
    base = (settings.PLATFORM_URL or "").rstrip("/")
    if not base:
        return ""
    return base + reverse("remediation:detail", args=[finding.organization.slug, finding.pk])


def where(finding) -> str:
    asset = finding.asset
    text = asset.endpoint
    if asset.hostname and asset.hostname not in text:
        text += f" ({asset.hostname})"
    return text


def task_for(link) -> Task:
    finding = link.finding
    full = link.integration.detail == link.integration.Detail.FULL
    title = f"[{finding.get_priority_display()}] {finding.title}"
    if full:
        title += f" on {where(finding)}"
    task = Task(
        task_id=link.task_id,
        title=title[:TITLE_LENGTH],
        priority=finding.get_priority_display(),
        priority_value=finding.priority,
        status=finding.get_status_display(),
        status_value=finding.status,
        due=finding.due_at.date().isoformat() if finding.due_at else "",
        link=finding_link(finding),
        full=full,
    )
    if full:
        task.where = where(finding)
        task.reasons = [str(r) for r in (finding.decision or {}).get("reasons", [])][:3]
        task.steps = [step.title for step in finding.steps.all()][:12]
    return task


def deadline_text(task: Task) -> str:
    if task.due:
        return f"Fix by {task.due} (the organization's response target for {task.priority})."
    return f"{task.priority} findings have no deadline."


def note(link, reason: str) -> str:
    """The comment a ticket gets for ``reason``: why it was closed, reopened or changed."""
    finding = link.finding
    noun = link.integration.ticket_noun
    when = _when(finding.verified_fixed_at or finding.resolved_at)
    if reason == "verified":
        closing = f" The platform closed this {noun}." if link.state == "open" else ""
        how = (finding.resolution or "").rstrip(".")
        if not how.startswith("Verified fixed"):
            # The reason alone does not say which check saw it: a retest, the cloud account or
            # the posture checks.
            by = f"Verified fixed by {finding.verified_by or 'a check'}"
            how = f"{by}: {how}" if how else by
        return f"{how}, on {when}.{closing}"
    if reason == "accepted":
        from remediation.lifecycle import current_acceptance

        acceptance = current_acceptance(finding)
        until = f" until {acceptance.expires_on:%Y-%m-%d}" if acceptance else ""
        return (
            f"Risk accepted{until}, approved by two people. The finding reopens when the "
            f"acceptance ends, and so does this {noun}."
        )
    if reason == "resolved":
        how = finding.resolution or "it is no longer seen"
        return (
            f"The platform no longer sees this problem ({how.rstrip('.')}), but no retest "
            f"confirmed the fix, so this {noun} stays open for you to close."
        )
    if reason in ("reopened", "still_present"):
        why = finding.status_note or "The platform sees the problem again."
        return f"Reopened: {why.rstrip('.')}."
    if reason == "priority":
        reasons = (finding.decision or {}).get("reasons") or []
        why = f" {reasons[0]}" if reasons and link.integration.detail == "full" else ""
        return f"Priority is now {finding.get_priority_display()}.{why}"
    if reason == "deadline":
        due = f"{finding.due_at:%Y-%m-%d}" if finding.due_at else "none"
        return f"New deadline: {due}."
    if reason == "fix_reported":
        return (
            f"Someone reported the fix in the platform. A retest will confirm it; this {noun} "
            "stays open until then."
        )
    if reason == "not_confirmed":
        why = finding.status_note or "The fix was not confirmed."
        return f"The fix was not confirmed: {why.rstrip('.')}."
    return ""


def _when(moment) -> str:
    moment = moment or timezone.now()
    return f"{moment:%Y-%m-%d %H:%M} UTC"


FOOTER = (
    "The platform keeps this {noun} in step with its finding: it closes it when a retest "
    "verifies the fix, and reopens it if the problem comes back. Closing it here asks for a "
    "retest; it does not resolve the finding."
)


# --- GitHub: Markdown ---------------------------------------------------------------------------


def markdown(task: Task, noun: str = "issue") -> str:
    lines = [f"**Priority:** {task.priority}. {deadline_text(task)}"]
    if task.reasons:
        lines.append("**Why:** " + " ".join(r.rstrip(".") + "." for r in task.reasons))
    if task.where:
        lines.append(f"**Where:** `{task.where}`")
    if task.steps:
        lines.append("")
        lines.append("**Plan**")
        lines.extend(f"- [ ] {step}" for step in task.steps)
    if task.link:
        lines.append("")
        lines.append(f"[Open the finding]({task.link})")
    lines.append("")
    lines.append(FOOTER.format(noun=noun))
    lines.append("")
    lines.append(f"<!-- {MARKER}: {task.task_id} -->")
    return "\n".join(lines)


# --- Jira: Atlassian Document Format ------------------------------------------------------------


def _text(value: str, *, bold: bool = False, link: str = "") -> dict:
    node = {"type": "text", "text": value}
    marks = []
    if bold:
        marks.append({"type": "strong"})
    if link:
        marks.append({"type": "link", "attrs": {"href": link}})
    if marks:
        node["marks"] = marks
    return node


def _paragraph(*nodes) -> dict:
    return {"type": "paragraph", "content": [node for node in nodes if node]}


def adf_text(text: str) -> dict:
    return {"type": "doc", "version": 1, "content": [_paragraph(_text(text))]}


def adf(task: Task, noun: str = "issue") -> dict:
    content = [
        _paragraph(
            _text("Priority: ", bold=True), _text(f"{task.priority}. "), _text(deadline_text(task))
        )
    ]
    if task.reasons:
        content.append(
            _paragraph(
                _text("Why: ", bold=True),
                _text(" ".join(r.rstrip(".") + "." for r in task.reasons)),
            )
        )
    if task.where:
        content.append(_paragraph(_text("Where: ", bold=True), _text(task.where)))
    if task.steps:
        content.append(_paragraph(_text("Plan", bold=True)))
        content.append(
            {
                "type": "bulletList",
                "content": [
                    {"type": "listItem", "content": [_paragraph(_text(step))]}
                    for step in task.steps
                ],
            }
        )
    if task.link:
        content.append(_paragraph(_text("Open the finding", link=task.link)))
    content.append(_paragraph(_text(FOOTER.format(noun=noun))))
    content.append(_paragraph(_text(f"{MARKER}: {task.task_id}")))
    return {"type": "doc", "version": 1, "content": content}


# --- Chat ---------------------------------------------------------------------------------------

HEADLINES = {
    ("open", ""): "New finding to fix",
    ("update", "priority"): "Priority raised",
    ("close", "verified"): "Verified fixed",
    ("close", "accepted"): "Risk accepted",
    ("reopen", ""): "Reopened",
    ("test", ""): "Test message",
}


def headline(action: str, reason: str = "") -> str:
    return HEADLINES.get((action, reason)) or HEADLINES.get((action, ""), "Update")


def _slack_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack(task: Task, *, action: str, reason: str = "", note_text: str = "") -> dict:
    head = headline(action, reason)
    title = _slack_escape(task.title)
    if task.link:
        title = f"<{task.link}|{title}>"
    lines = [f"*{head}* · {task.priority}", title]
    if note_text and action != "open":
        lines.append(_slack_escape(note_text))
    context = deadline_text(task) if action in ("open", "update", "reopen") else task.status
    return {
        "text": f"{head}: {task.title}",
        "blocks": [
            {"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(lines)}},
            {"type": "context", "elements": [{"type": "mrkdwn", "text": _slack_escape(context)}]},
        ],
    }


def teams(task: Task, *, action: str, reason: str = "", note_text: str = "") -> dict:
    head = headline(action, reason)
    body = [
        {"type": "TextBlock", "text": head, "weight": "Bolder", "size": "Medium", "wrap": True},
        {"type": "TextBlock", "text": task.title, "wrap": True},
    ]
    if note_text and action != "open":
        body.append({"type": "TextBlock", "text": note_text, "wrap": True})
    facts = [
        {"title": "Priority", "value": task.priority},
        {"title": "Status", "value": task.status},
    ]
    if task.due:
        facts.append({"title": "Fix by", "value": task.due})
    body.append({"type": "FactSet", "facts": facts})
    card = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": body,
    }
    if task.link:
        card["actions"] = [
            {"type": "Action.OpenUrl", "title": "Open the finding", "url": task.link}
        ]
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": card,
            }
        ],
    }


# --- Signed webhook: one event per change -------------------------------------------------------

EVENT_TYPES = {
    "open": "task.opened",
    "update": "task.updated",
    "close": "task.closed",
    "reopen": "task.reopened",
    "note": "task.commented",
    "test": "ping",
}


def event(link, *, action: str, reason: str = "", note_text: str = "", organization=None) -> dict:
    data: dict = {"reason": reason, "note": note_text}
    if link is not None:
        task = task_for(link)
        data.update(
            {
                "task": task.task_id,
                "finding": link.finding_id,
                "organization": link.finding.organization.slug,
                "title": task.title,
                "priority": task.priority_value,
                "status": task.status_value,
                "due": task.due or None,
                "link": task.link or None,
            }
        )
        if task.full:
            data.update({"where": task.where, "reasons": task.reasons, "steps": task.steps})
    elif organization is not None:
        data["organization"] = organization.slug
    return {
        "type": EVENT_TYPES[action],
        "timestamp": timezone.now().isoformat().replace("+00:00", "Z"),
        "data": data,
    }


def statuses() -> dict[str, str]:
    """What a finding's status is called, for the event documentation on the page."""
    return dict(Finding.Status.choices)
