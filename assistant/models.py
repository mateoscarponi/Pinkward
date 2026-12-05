"""The remediation assistant's settings per organization and its drafts (ADR 0013)."""

from django.conf import settings
from django.db import models
from django.utils import timezone

from orgs.models import Organization
from remediation.models import Finding


class Provider(models.TextChoices):
    OFFLINE = "offline", "Built-in (offline)"
    HOSTED = "hosted", "Hosted model"
    LOCAL = "local", "Local model (Ollama)"


class AssistantSettings(models.Model):
    """Off until an administrator turns it on; the offline provider unless they choose another."""

    organization = models.OneToOneField(
        Organization, on_delete=models.CASCADE, related_name="assistant_settings"
    )
    enabled = models.BooleanField(default=False)
    provider = models.CharField(max_length=10, choices=Provider.choices, default=Provider.OFFLINE)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name_plural = "assistant settings"

    def __str__(self) -> str:
        state = self.get_provider_display() if self.enabled else "off"
        return f"Assistant for {self.organization}: {state}"


class Draft(models.Model):
    """One answer of the assistant about one finding. A draft until a person reviews it."""

    class Status(models.TextChoices):
        PENDING = "pending", "Being written"
        DRAFT = "draft", "Draft"
        REVIEWED = "reviewed", "Reviewed"
        DISCARDED = "discarded", "Discarded"
        FAILED = "failed", "Failed"

    SHOWN = (Status.DRAFT, Status.REVIEWED)
    # Badge tone of each status (docs/colors.md): a draft waits for a person, so amber.
    BADGES = {
        Status.PENDING: "running",
        Status.DRAFT: "warn",
        Status.REVIEWED: "ok",
        Status.DISCARDED: "neutral",
        Status.FAILED: "neutral",
    }

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="assistant_drafts"
    )
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="assistant_drafts")
    provider = models.CharField(max_length=10, choices=Provider.choices)
    model = models.CharField(max_length=120, blank=True)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.PENDING)
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    requested_at = models.DateTimeField(default=timezone.now)
    finished_at = models.DateTimeField(null=True, blank=True)
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    reviewed_at = models.DateTimeField(null=True, blank=True)
    # What the draft was written from: the knowledge entry and the priority at that moment.
    basis = models.JSONField(default=dict, blank=True)
    # The numbered sources ({id, kind, title, location, text}) and the further reading.
    sources = models.JSONField(default=list, blank=True)
    references = models.JSONField(default=list, blank=True)
    # {"summary": [...], "why": [...], "steps": [...]}, each item {"text", "sources"}.
    answer = models.JSONField(default=dict, blank=True)
    # The result of every check on the answer: {id, name, passed, detail}.
    checks = models.JSONField(default=list, blank=True)
    # The redacted text that left the platform, and how to put the hidden values back here.
    sent = models.TextField(blank=True)
    replacements = models.JSONField(default=dict, blank=True)
    redactions = models.PositiveIntegerField(default=0)
    sent_bytes = models.PositiveIntegerField(default=0)
    error = models.CharField(max_length=300, blank=True)

    class Meta:
        ordering = ["-requested_at", "-pk"]
        indexes = [
            models.Index(fields=["organization", "requested_at"]),
            models.Index(fields=["finding", "requested_at"]),
        ]

    def __str__(self) -> str:
        return f"{self.get_status_display()} about {self.finding_id} ({self.provider})"

    @property
    def badge(self) -> str:
        return self.BADGES.get(self.status, "neutral")

    @property
    def is_shown(self) -> bool:
        return self.status in self.SHOWN

    @property
    def stale(self) -> bool:
        """The finding's priority, score or rule changed after the draft was written."""
        finding = self.finding
        decision = finding.decision or {}
        return bool(self.basis) and (
            self.basis.get("priority") != finding.priority
            or self.basis.get("score") != finding.score
            or self.basis.get("rule") != decision.get("rule", "")
        )

    def source_ids(self) -> set[str]:
        return {source["id"] for source in self.sources}
