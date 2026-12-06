"""Ticket and chat integrations (ADR 0015): where an organization's findings go, and how each one
was told what happened to its finding."""

from __future__ import annotations

import secrets

from django.conf import settings
from django.db import models
from django.utils import timezone

from orgs.models import Organization
from remediation.models import Finding
from remediation.prioritization import PRIORITY_RANK

# No 0/O or 1/I: the reference is read from a page and typed into an environment variable name.
REFERENCE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _reference() -> str:
    return "".join(secrets.choice(REFERENCE_ALPHABET) for _ in range(8))


class Integration(models.Model):
    """One place an organization's findings go: a tracker project, a chat channel or a webhook.

    Nothing secret is stored here. The token, the chat address and the signing secret are read
    from environment variables named after ``reference`` (see ``integrations.secrets``).
    """

    class Kind(models.TextChoices):
        GITHUB = "github", "GitHub Issues"
        JIRA = "jira", "Jira Cloud"
        SLACK = "slack", "Slack channel"
        TEAMS = "teams", "Microsoft Teams channel"
        WEBHOOK = "webhook", "Signed webhook"

    class Detail(models.TextChoices):
        FULL = "full", "Everything needed to fix it: the address, the reasons and the plan"
        BRIEF = "brief", "Only the title, priority, deadline and a link back"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="integrations"
    )
    kind = models.CharField(max_length=8, choices=Kind.choices)
    name = models.CharField(max_length=80)
    reference = models.CharField(max_length=8, unique=True, default=_reference, editable=False)
    repository = models.CharField(max_length=140, blank=True, help_text="GitHub: owner/name.")
    site = models.CharField(max_length=253, blank=True, help_text="Jira: your-site.atlassian.net.")
    project = models.CharField(max_length=20, blank=True, help_text="Jira: the project key.")
    issue_type = models.CharField(max_length=60, blank=True, help_text="Jira: Task by default.")
    url = models.CharField(max_length=500, blank=True, help_text="Signed webhook: its address.")
    min_priority = models.CharField(
        max_length=10, choices=Finding.Priority.choices, default=Finding.Priority.URGENT
    )
    detail = models.CharField(max_length=5, choices=Detail.choices, default=Detail.FULL)
    enabled = models.BooleanField(default=True)
    verified_at = models.DateTimeField(
        null=True, blank=True, help_text="When the last connection test passed."
    )
    receiving_at = models.DateTimeField(
        null=True, blank=True, help_text="When a signed message from the tracker last arrived."
    )
    paused_reason = models.CharField(
        max_length=300,
        blank=True,
        help_text="Why nothing is sent until an administrator tries again (a refused token...).",
    )
    last_error = models.CharField(max_length=300, blank=True)
    waiting_until = models.DateTimeField(
        null=True,
        blank=True,
        help_text="Nothing is sent before then: the other side asked the platform to slow down.",
    )
    slowdowns = models.PositiveSmallIntegerField(
        default=0, help_text="Requests to slow down in a row; each one waits longer."
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name", "pk"]

    def __str__(self) -> str:
        return self.name

    @property
    def is_tracker(self) -> bool:
        return self.kind in (self.Kind.GITHUB, self.Kind.JIRA)

    @property
    def is_chat(self) -> bool:
        return self.kind in (self.Kind.SLACK, self.Kind.TEAMS)

    @property
    def receives(self) -> bool:
        """Whether the tracker can tell the platform what happened to a ticket."""
        return self.kind in (self.Kind.GITHUB, self.Kind.JIRA, self.Kind.WEBHOOK)

    @property
    def min_rank(self) -> int:
        return PRIORITY_RANK[self.min_priority]

    @property
    def is_waiting(self) -> bool:
        return self.waiting_until is not None and self.waiting_until > timezone.now()

    @property
    def where(self) -> str:
        """The place, in the words of its own tool."""
        if self.kind == self.Kind.GITHUB:
            return self.repository
        if self.kind == self.Kind.JIRA:
            return f"{self.project} on {self.site}"
        if self.kind == self.Kind.WEBHOOK:
            return self.url
        return "the channel of its address"

    @property
    def ticket_noun(self) -> str:
        return {
            self.Kind.GITHUB: "issue",
            self.Kind.JIRA: "issue",
            self.Kind.WEBHOOK: "task",
        }.get(self.kind, "message")


class TicketLink(models.Model):
    """One finding as a ticket of one integration, and what that ticket was last told."""

    class State(models.TextChoices):
        PENDING = "pending", "Not sent yet"
        OPEN = "open", "Open"
        CLOSED = "closed", "Closed"

    class ClosedBy(models.TextChoices):
        NONE = "", "—"
        PLATFORM = "platform", "Closed by the platform"
        DONE = "done", "Closed as done in the tracker"
        WITHOUT_FIX = "without_fix", "Closed without a fix in the tracker"

    integration = models.ForeignKey(Integration, on_delete=models.CASCADE, related_name="links")
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="ticket_links")
    task_id = models.CharField(
        max_length=40, unique=True, help_text="The marker the ticket carries: BW-<reference>-<id>."
    )
    remote_id = models.CharField(max_length=80, blank=True, help_text="Issue number or key.")
    remote_url = models.CharField(max_length=500, blank=True)
    state = models.CharField(max_length=8, choices=State.choices, default=State.PENDING)
    closed_by = models.CharField(max_length=12, choices=ClosedBy.choices, blank=True)
    awaiting_verification = models.BooleanField(
        default=False, help_text="The tracker said it is done; a retest decides."
    )
    pushed = models.JSONField(
        default=dict, blank=True, help_text="What the ticket was last told about its finding."
    )
    remote_updated_at = models.DateTimeField(
        null=True, blank=True, help_text="The newest change from the tracker that was applied."
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at", "-pk"]
        constraints = [
            models.UniqueConstraint(
                fields=["integration", "finding"], name="one_ticket_per_finding"
            )
        ]

    def __str__(self) -> str:
        return self.task_id

    @property
    def waits_for_retest(self) -> bool:
        """Closed as done in the tracker, and the finding still waits for its retest: once the
        retest has spoken, the page says what it found, even before the tracker hears of it."""
        return self.awaiting_verification and self.finding.status == Finding.Status.MITIGATED


# Why a message was sent, in the words of the integration's page.
REASONS = {
    "verified": "verified fixed",
    "accepted": "risk accepted",
    "resolved": "no longer seen",
    "reopened": "seen again",
    "still_present": "still there after the fix",
    "priority": "new priority",
    "deadline": "new deadline",
    "fix_reported": "fix reported",
    "not_confirmed": "fix not confirmed",
}


class Delivery(models.Model):
    """One message to a tracker, a channel or a webhook: queued by the sync, sent by the
    background job, and tried again with growing waits when the other side is not ready."""

    class Action(models.TextChoices):
        OPEN = "open", "Create"
        UPDATE = "update", "Update"
        CLOSE = "close", "Close"
        REOPEN = "reopen", "Reopen"
        NOTE = "note", "Comment"
        TEST = "test", "Test"

    class Status(models.TextChoices):
        PENDING = "pending", "Waiting to be sent"
        SENT = "sent", "Sent"
        FAILED = "failed", "Failed"
        SKIPPED = "skipped", "No longer needed"

    integration = models.ForeignKey(
        Integration, on_delete=models.CASCADE, related_name="deliveries"
    )
    link = models.ForeignKey(
        TicketLink, null=True, blank=True, on_delete=models.CASCADE, related_name="deliveries"
    )
    key = models.CharField(max_length=120, unique=True, help_text="Makes each message unique.")
    action = models.CharField(max_length=8, choices=Action.choices)
    reason = models.CharField(max_length=20, blank=True)
    status = models.CharField(max_length=8, choices=Status.choices, default=Status.PENDING)
    attempts = models.PositiveSmallIntegerField(default=0)
    next_attempt_at = models.DateTimeField(default=timezone.now)
    last_error = models.CharField(max_length=300, blank=True)
    response_status = models.PositiveSmallIntegerField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    sent_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "-pk"]
        indexes = [models.Index(fields=["status", "next_attempt_at"], name="delivery_due")]

    def __str__(self) -> str:
        return f"{self.get_action_display()} {self.link or self.integration}"

    @property
    def reason_text(self) -> str:
        return REASONS.get(self.reason, self.reason.replace("_", " "))


class InboundEvent(models.Model):
    """A signed message from a tracker, recorded once by its own identifier."""

    class Outcome(models.TextChoices):
        APPLIED = "applied", "Applied"
        IGNORED = "ignored", "Nothing to do"

    integration = models.ForeignKey(Integration, on_delete=models.CASCADE, related_name="events")
    link = models.ForeignKey(
        TicketLink, null=True, blank=True, on_delete=models.SET_NULL, related_name="events"
    )
    event_id = models.CharField(max_length=120)
    received_at = models.DateTimeField(default=timezone.now)
    summary = models.CharField(max_length=300)
    outcome = models.CharField(max_length=8, choices=Outcome.choices)
    note = models.CharField(max_length=300, blank=True)

    class Meta:
        ordering = ["-received_at", "-pk"]
        constraints = [
            models.UniqueConstraint(fields=["integration", "event_id"], name="one_event_per_id")
        ]

    def __str__(self) -> str:
        return self.summary
