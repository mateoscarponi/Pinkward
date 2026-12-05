from django.conf import settings
from django.db import models

from orgs.models import Organization
from remediation.models import Finding
from scopes.models import Scope


class Lookalike(models.Model):
    """A domain that imitates one of the organization's verified domains (ADR 0010).

    Found in certificate transparency logs and described from public DNS records only. It belongs
    to someone else: nothing is ever sent to it, and it is shown only to the organization it
    imitates.
    """

    class Status(models.TextChoices):
        ACTIVE = "active", "Active: it has an address or mail"
        QUIET = "quiet", "Watching: no address or mail yet"
        GONE = "gone", "Gone: no longer in DNS"
        OURS = "ours", "Ours"
        HARMLESS = "harmless", "Harmless"

    DECIDED = (Status.OURS, Status.HARMLESS)

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="lookalikes"
    )
    scope = models.ForeignKey(
        Scope, null=True, blank=True, on_delete=models.SET_NULL, related_name="lookalikes"
    )
    imitates = models.CharField(max_length=253, help_text="The verified domain it looks like.")
    name = models.CharField(max_length=253, help_text="The look-alike, as registered (ASCII).")
    display = models.CharField(
        max_length=253, blank=True, help_text="How it reads, for names written in punycode."
    )
    techniques = models.JSONField(default=list, blank=True)
    explanation = models.CharField(max_length=300, blank=True)
    names_seen = models.JSONField(
        default=list, blank=True, help_text="Host names under it found in certificates."
    )
    certificates = models.PositiveIntegerField(default=0)
    newest_certificate_at = models.DateTimeField(null=True, blank=True)
    newest_certificate_issuer = models.CharField(max_length=300, blank=True)
    newest_certificate_id = models.CharField(max_length=40, blank=True)
    dns = models.JSONField(
        default=dict, blank=True, help_text="Public DNS facts at the last check."
    )
    dns_checked_at = models.DateTimeField(null=True, blank=True)
    dns_misses = models.PositiveSmallIntegerField(
        default=0, help_text="Checks in a row that found no DNS records."
    )
    registered = models.BooleanField(default=False)
    has_address = models.BooleanField(default=False)
    has_mail = models.BooleanField(default=False)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.QUIET)
    decided_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    decided_at = models.DateTimeField(null=True, blank=True)
    decision_note = models.CharField(max_length=500, blank=True)
    decided_signals = models.JSONField(
        default=dict, blank=True, help_text="What it had when a person decided, to spot news."
    )
    finding = models.ForeignKey(
        Finding, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()

    class Meta:
        ordering = ["imitates", "name"]
        constraints = [
            models.UniqueConstraint(fields=["organization", "name"], name="unique_lookalike")
        ]

    def __str__(self) -> str:
        return f"{self.display or self.name} (imitates {self.imitates})"

    @property
    def is_decided(self) -> bool:
        return self.status in self.DECIDED

    @property
    def is_idn(self) -> bool:
        return self.display != self.name and bool(self.display)

    @property
    def display_parts(self) -> list[tuple[str, bool]]:
        """The name as it reads, in runs of (text, from another alphabet): pages mark the letters
        that only look Latin, which would otherwise be invisible."""
        parts: list[tuple[str, bool]] = []
        for char in self.display or self.name:
            foreign = not char.isascii()
            if parts and parts[-1][1] == foreign:
                parts[-1] = (parts[-1][0] + char, foreign)
            else:
                parts.append((char, foreign))
        return parts

    @property
    def certificate_url(self) -> str:
        """The newest certificate in the crt.sh log; none for training data, whose log ids are
        made up."""
        if self.organization.is_training or not self.newest_certificate_id.isdigit():
            return ""
        return f"https://crt.sh/?id={self.newest_certificate_id}"


class LookalikeCheck(models.Model):
    """One check of an organization's look-alike domains: certificate logs, then DNS."""

    class Trigger(models.TextChoices):
        SCHEDULE = "schedule", "Weekly monitoring"
        MANUAL = "manual", "Started by a person"
        TRAINING = "training", "Training data"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="lookalike_checks"
    )
    trigger = models.CharField(max_length=8, choices=Trigger.choices)
    started_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    started_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    brands = models.JSONField(default=list, blank=True)
    queries = models.PositiveIntegerField(default=0, help_text="Questions to the certificate logs.")
    names_seen = models.PositiveIntegerField(default=0)
    found = models.PositiveIntegerField(default=0, help_text="Look-alikes in this check.")
    new = models.PositiveIntegerField(default=0)
    dns_checked = models.PositiveIntegerField(default=0)
    findings_opened = models.PositiveIntegerField(default=0)
    errors = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-started_at", "-pk"]

    def __str__(self) -> str:
        return f"Look-alike check of {self.organization} at {self.started_at:%Y-%m-%d %H:%M}"
