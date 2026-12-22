from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models

from inventory.models import Asset
from orgs.models import Organization

from . import sla


class Finding(models.Model):
    """An exposed service matched to a fingerprint, with a priority and a plan."""

    class Priority(models.TextChoices):
        IMMEDIATE = "immediate", "Immediate"
        URGENT = "urgent", "Urgent"
        PLANNED = "planned", "Planned"
        MONITOR = "monitor", "Monitor"

    class Status(models.TextChoices):
        OPEN = "open", "Open"
        MITIGATED = "mitigated", "Fix reported, awaiting confirmation"
        RESOLVED = "resolved", "Resolved"
        ACCEPTED = "accepted", "Risk accepted"

    ACTIVE_STATUSES = (Status.OPEN, Status.MITIGATED)

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="findings"
    )
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name="findings")
    fingerprint_id = models.CharField(max_length=64)
    title = models.CharField(max_length=200)
    priority = models.CharField(max_length=10, choices=Priority.choices, default=Priority.MONITOR)
    priority_rank = models.PositiveSmallIntegerField(default=1)
    score = models.PositiveSmallIntegerField(default=0)
    decision = models.JSONField(default=dict, blank=True)
    cves = models.JSONField(default=list, blank=True)
    epss_max = models.FloatField(null=True, blank=True)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.OPEN)
    status_note = models.TextField(blank=True)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    resolved_at = models.DateTimeField(null=True, blank=True)
    resolution = models.CharField(max_length=255, blank=True)
    reopened_count = models.PositiveIntegerField(default=0)
    verified_fixed_at = models.DateTimeField(
        null=True, blank=True, help_text="When a retest confirmed that the issue is gone."
    )
    verification = models.JSONField(
        default=dict, blank=True, help_text="Evidence of the latest retest."
    )
    change = models.JSONField(
        default=dict,
        blank=True,
        help_text="For a finding opened by surface monitoring: what changed, and when it was seen.",
    )
    triage = models.JSONField(
        default=dict,
        blank=True,
        help_text="What people found when they looked for signs of an intrusion.",
    )
    # Response deadline (the organization's target for the priority), counted from first_seen or
    # from the last time the finding was reopened.
    opened_at = models.DateTimeField(
        null=True, blank=True, help_text="Start of the current open period: first seen or reopened."
    )
    due_at = models.DateTimeField(
        null=True, blank=True, help_text="Deadline from the organization's response targets."
    )
    overdue_since = models.DateTimeField(
        null=True, blank=True, help_text="When the platform acted on the missed deadline."
    )
    retest_due_at = models.DateTimeField(
        null=True, blank=True, help_text="A retest the platform scheduled, and when it runs."
    )
    retest_note = models.CharField(max_length=300, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-priority_rank", "first_seen"]
        constraints = [
            models.UniqueConstraint(fields=["asset", "fingerprint_id"], name="unique_finding")
        ]

    def __str__(self) -> str:
        return f"{self.title} on {self.asset}"

    def save(self, *args, update_fields=None, **kwargs):
        from .history import follow

        super().save(*args, update_fields=update_fields, **kwargs)
        if update_fields is None or "status" in update_fields:
            follow(self)

    def mark_reopened(self, when) -> None:
        """The problem is back (in place, not saved): a new open period, with nothing left over
        from the last one. An old "Verified fixed" must never outlive the fix it was about."""
        self.status = self.Status.OPEN
        self.resolved_at = None
        self.resolution = ""
        self.verified_fixed_at = None
        # A retest that saw the door closed and waited for a person spoke of the last period.
        self.verification = {k: v for k, v in (self.verification or {}).items() if k != "held"}
        self.reopened_count += 1
        self.opened_at = when  # a fresh deadline from now on
        self.overdue_since = None

    @property
    def is_active(self) -> bool:
        return self.status in self.ACTIVE_STATUSES

    @property
    def verified_by(self) -> str:
        """Which check stands behind "Verified fixed", in a few words; "" when none does.

        Three things can earn the label: a retest, a check of a connected cloud account and the
        daily posture checks. Whoever reads the label must be told which one it was."""
        if not self.verified_fixed_at:
            return ""
        source = (self.verification or {}).get("source")
        if source == "cloud":
            return "a check of the cloud account"
        if source == "monitoring":
            return "the posture checks"
        if (self.verification or {}).get("recorded"):
            return "the practice scenario's recorded answer"
        return "a retest"

    @property
    def time_to_remediation(self):
        if self.resolved_at is None:
            return None
        return self.resolved_at - self.first_seen


class Fix(models.Model):
    """One time a finding was closed, and what became of it (``remediation.history``)."""

    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="fixes")
    fixed_at = models.DateTimeField()
    proven = models.BooleanField(help_text="A test or a check saw that it is gone.")
    came_back_at = models.DateTimeField(null=True, blank=True)
    recheck_due_at = models.DateTimeField(null=True, blank=True)
    rechecked_at = models.DateTimeField(
        null=True, blank=True, help_text="When a second test found it still fixed."
    )

    class Meta:
        ordering = ["fixed_at"]
        verbose_name_plural = "fixes"
        constraints = [
            models.UniqueConstraint(
                fields=["finding"],
                condition=models.Q(came_back_at__isnull=True),
                name="one_current_fix",
            )
        ]
        indexes = [models.Index(fields=["recheck_due_at"], name="fix_recheck_due")]

    def __str__(self) -> str:
        return f"{self.finding.title}: fixed {self.fixed_at:%Y-%m-%d}"


class ResponseTargets(models.Model):
    """How many days an organization gives itself to fix each priority: its SLA.

    The defaults borrow three numbers of CISA's BOD 26-04 (3, 14 and 60 days), not its table
    (ADR 0003); Monitor has no deadline unless the organization sets one.
    """

    class Profile(models.TextChoices):
        OWN = "own", "Days by priority"
        BOD = "bod-26-04", "CISA BOD 26-04, for problems with a known flaw (CVE)"

    DEFAULTS = {"immediate": 3, "urgent": 14, "planned": 60, "monitor": None}
    _days = [MinValueValidator(1), MaxValueValidator(730)]

    organization = models.OneToOneField(
        Organization, on_delete=models.CASCADE, related_name="response_targets"
    )
    immediate_days = models.PositiveSmallIntegerField(default=3, validators=_days)
    urgent_days = models.PositiveSmallIntegerField(default=14, validators=_days)
    planned_days = models.PositiveSmallIntegerField(default=60, validators=_days)
    monitor_days = models.PositiveSmallIntegerField(null=True, blank=True, validators=_days)
    profile = models.CharField(max_length=12, choices=Profile.choices, default=Profile.OWN)
    exploited_hours = models.PositiveSmallIntegerField(
        null=True,
        blank=True,
        choices=[(24, "24 hours"), (48, "48 hours"), (72, "72 hours")],
        help_text="For what is open to the internet and attackers already use; empty for no rule.",
    )
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name_plural = "response targets"

    def __str__(self) -> str:
        return f"Response targets of {self.organization}"

    def days(self) -> sla.Targets:
        return sla.Targets(
            {
                "immediate": self.immediate_days,
                "urgent": self.urgent_days,
                "planned": self.planned_days,
                "monitor": self.monitor_days,
            },
            profile=self.profile,
            hours=self.exploited_hours,
        )


class RiskAcceptance(models.Model):
    """A request to live with a finding until a date. A second administrator must approve it."""

    class Status(models.TextChoices):
        PENDING = "pending", "Waiting for a second administrator"
        APPROVED = "approved", "Approved"
        REJECTED = "rejected", "Rejected"
        WITHDRAWN = "withdrawn", "Withdrawn"
        EXPIRED = "expired", "Expired"
        ENDED = "ended", "Ended early"

    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="acceptances")
    reason = models.TextField()
    expires_on = models.DateField(help_text="The finding reopens the day after.")
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    requested_at = models.DateTimeField(auto_now_add=True)
    decided_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    decided_at = models.DateTimeField(null=True, blank=True)
    decision_note = models.TextField(blank=True)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.PENDING)

    class Meta:
        ordering = ["-requested_at", "-pk"]
        constraints = [
            models.UniqueConstraint(
                fields=["finding"],
                condition=models.Q(status="pending"),
                name="one_pending_acceptance_per_finding",
            )
        ]

    def __str__(self) -> str:
        return f"Risk acceptance of {self.finding} until {self.expires_on}"


class KevAlert(models.Model):
    """CISA said attackers use a flaw of what is behind this finding. Raised once per flaw."""

    class Reason(models.TextChoices):
        LISTED = "listed", "New in CISA's catalogue"
        RANSOMWARE = "ransomware", "Now used by ransomware groups"

    organization = models.ForeignKey(
        "orgs.Organization", on_delete=models.CASCADE, related_name="kev_alerts"
    )
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="kev_alerts")
    cve_id = models.CharField(max_length=24)
    reason = models.CharField(max_length=10, choices=Reason.choices, default=Reason.LISTED)
    created_at = models.DateTimeField(auto_now_add=True)
    seen_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    seen_at = models.DateTimeField(null=True, blank=True)
    # The one look at the service after the alert, or why there was none.
    recheck_run = models.ForeignKey(
        "validation.TestRun", null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    recheck_note = models.CharField(max_length=255, blank=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["finding", "cve_id", "reason"], name="one_kev_alert_per_flaw"
            )
        ]

    def __str__(self) -> str:
        return f"{self.cve_id} on {self.finding}"

    def _flaw(self) -> dict:
        return next((c for c in self.finding.cves if c["id"] == self.cve_id), {})

    @property
    def certain(self) -> bool:
        """The version we know is an affected one, or the source reported the flaw itself."""
        return bool(self._flaw().get("active"))

    @property
    def concerned(self) -> bool:
        flaw = self._flaw()
        return bool(flaw) and flaw.get("version") != "fixed"


class PlanStep(models.Model):
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="steps")
    order = models.PositiveSmallIntegerField()
    title = models.CharField(max_length=200)
    detail = models.TextField()
    done = models.BooleanField(default=False)
    done_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    done_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["order"]

    def __str__(self) -> str:
        return f"{self.order}. {self.title}"
