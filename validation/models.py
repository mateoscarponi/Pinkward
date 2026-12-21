"""Testing policies, emergency stop, test runs and the audit of every probe (ADR 0006)."""

from __future__ import annotations

from datetime import UTC

from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.utils import timezone

from core import signatures
from orgs.models import Organization
from remediation.models import Finding
from scopes.models import Scope

# What each signature is for: one never passes for the other (core.signatures).
RULES = "pinkward/rules-of-engagement/v1"
LEVEL3 = "pinkward/level-3-approval/v1"


def _moment(value) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds") if value else ""


class Level(models.IntegerChoices):
    PASSIVE = 0, "0 · Passive"
    SAFE_ACTIVE = 1, "1 · Safe active"
    NON_INTRUSIVE = 2, "2 · Non-intrusive checks"
    SIMULATION = 3, "3 · Controlled simulation"


class TestingPolicy(models.Model):
    """Rules of engagement for one verified scope, signed by an administrator.

    A person signs by accepting them on the page, and the platform seals what they accepted with
    its key (ADR 0025). Rules that no longer match their seal allow nothing, as if unsigned.
    """

    __test__ = False  # not a pytest test class

    scope = models.OneToOneField(Scope, on_delete=models.CASCADE, related_name="testing_policy")
    level = models.PositiveSmallIntegerField(choices=Level.choices, default=Level.PASSIVE)
    rules_of_engagement = models.TextField(
        blank=True,
        help_text="What may be tested, when, and who to call if something goes wrong.",
    )
    contact = models.CharField(max_length=200, blank=True)
    window_start = models.TimeField(null=True, blank=True, help_text="Daily start, UTC.")
    window_end = models.TimeField(null=True, blank=True, help_text="Daily end, UTC.")
    max_probes_per_minute = models.PositiveSmallIntegerField(
        default=60, validators=[MinValueValidator(1), MaxValueValidator(600)]
    )
    signed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    signed_at = models.DateTimeField(null=True, blank=True)
    level3_approved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    level3_approved_at = models.DateTimeField(null=True, blank=True)
    sealed_at = models.DateTimeField(null=True, blank=True)
    signature = models.CharField(max_length=200, blank=True)
    level3_signature = models.CharField(max_length=200, blank=True)
    protected_exception = models.TextField(
        blank=True,
        help_text="Why factory, building or medical equipment in this scope may receive active "
        "tests, and who is standing by.",
    )
    maintenance_start = models.DateTimeField(null=True, blank=True)
    maintenance_end = models.DateTimeField(null=True, blank=True)
    # Where the next check of the whole network starts, as a position in the list of its addresses.
    sweep_next = models.PositiveIntegerField(default=0)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name_plural = "testing policies"

    def __str__(self) -> str:
        return f"Testing policy for {self.scope}"

    @property
    def is_signed(self) -> bool:
        return bool(self.signed_by_id and self.signed_at and self.rules_of_engagement.strip())

    def _terms(self) -> dict:
        """What the platform signs. Migration 0004 has a copy, for rules signed before it."""
        return {
            "organization": self.scope.organization_id,
            "scope": self.scope_id,
            "scope_kind": str(self.scope.kind),
            "scope_value": self.scope.value,
            "level": int(self.level),
            "rules": self.rules_of_engagement,
            "contact": self.contact,
            "window": [t.isoformat() if t else "" for t in (self.window_start, self.window_end)],
            "rate": self.max_probes_per_minute,
            "protected_exception": self.protected_exception,
            "maintenance": [_moment(self.maintenance_start), _moment(self.maintenance_end)],
            "signed_by": self.signed_by_id,
            "signed_at": _moment(self.signed_at),
            "sealed_at": _moment(self.sealed_at),
        }

    def _approval(self) -> dict:
        return {
            "rules": self.signature,
            "approved_by": self.level3_approved_by_id,
            "approved_at": _moment(self.level3_approved_at),
        }

    def sign(self, user) -> None:
        """``user`` accepts the rules as they are now (in place, not saved). Any change needs a
        fresh second approval for level 3."""
        self.signed_by = user
        self.signed_at = self.sealed_at = timezone.now()
        self.level3_approved_by = self.level3_approved_at = None
        self.level3_signature = ""
        self.signature = signatures.seal(RULES, self._terms())

    def approve_level3(self, user) -> None:
        """The second administrator agrees (in place, not saved)."""
        self.level3_approved_by = user
        self.level3_approved_at = timezone.now()
        self.level3_signature = signatures.seal(LEVEL3, self._approval())

    @property
    def is_sealed(self) -> bool:
        """Whether the rules still say what was signed."""
        return signatures.holds(RULES, self._terms(), self.signature)

    @property
    def is_broken(self) -> bool:
        """Someone signed them, and they no longer match: changed outside the platform's page, or
        sealed with a key that is no longer trusted."""
        return self.is_signed and not self.is_sealed

    @property
    def sealed_later(self) -> bool:
        """Signed before the platform had a key, and sealed as they were when it got one."""
        return bool(self.sealed_at and self.signed_at and self.sealed_at != self.signed_at)

    @property
    def level3_approved(self) -> bool:
        return bool(
            self.level3_approved_by_id
            and self.level3_approved_at
            and self.level3_approved_by_id != self.signed_by_id
            and signatures.holds(LEVEL3, self._approval(), self.level3_signature)
        )

    def effective_level(self) -> int:
        """The level tests may use now: unsigned rules, or rules that do not match
        their seal, mean passive; unapproved level 3 means 2."""
        if not self.scope.is_active or not self.is_signed or not self.is_sealed:
            return Level.PASSIVE
        if self.level == Level.SIMULATION and not self.level3_approved:
            return Level.NON_INTRUSIVE
        return self.level

    def in_window(self, now=None) -> bool:
        if self.window_start is None or self.window_end is None:
            return True
        current = (now or timezone.now()).astimezone(UTC).time()
        if self.window_start <= self.window_end:
            return self.window_start <= current <= self.window_end
        return current >= self.window_start or current <= self.window_end  # crosses midnight

    def protected_allowed(self, now=None) -> bool:
        """Protected packs may be tested only with a recorded exception, inside its window."""
        now = now or timezone.now()
        return bool(
            self.protected_exception.strip()
            and self.maintenance_start
            and self.maintenance_end
            and self.maintenance_start <= now <= self.maintenance_end
        )


class TestingControl(models.Model):
    """Organization-wide emergency stop."""

    __test__ = False  # not a pytest test class

    organization = models.OneToOneField(
        Organization, on_delete=models.CASCADE, related_name="testing_control"
    )
    stopped = models.BooleanField(default=False)
    changed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    changed_at = models.DateTimeField(null=True, blank=True)

    def __str__(self) -> str:
        return f"Testing control for {self.organization}"


class TestRun(models.Model):
    __test__ = False  # not a pytest test class

    class Status(models.TextChoices):
        RUNNING = "running", "Running"
        COMPLETED = "completed", "Completed"
        STOPPED = "stopped", "Stopped"
        REFUSED = "refused", "Refused"

    class Kind(models.TextChoices):
        SCOPE = "scope", "Scope test"
        RETEST = "retest", "Retest of one finding"
        SWEEP = "sweep", "Check of a whole network"
        RECHECK = "recheck", "New look after a CISA alert"
        PAGES = "pages", "Reading of your web pages"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="test_runs"
    )
    scope = models.ForeignKey(Scope, on_delete=models.CASCADE, related_name="test_runs")
    finding = models.ForeignKey(
        Finding, null=True, blank=True, on_delete=models.SET_NULL, related_name="retests"
    )
    kind = models.CharField(max_length=8, choices=Kind.choices, default=Kind.SCOPE)
    level = models.PositiveSmallIntegerField(choices=Level.choices)
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.RUNNING)
    started_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    probes_sent = models.PositiveIntegerField(default=0)
    probes_denied = models.PositiveIntegerField(default=0)
    open_services = models.PositiveIntegerField(default=0)
    issues_found = models.PositiveIntegerField(default=0)
    summary = models.TextField(blank=True)
    # For a check of a whole network: which addresses this run covered (ADR 0011).
    sweep = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-started_at"]

    def __str__(self) -> str:
        return f"{self.get_kind_display()} of {self.scope} at level {self.level}"


class Probe(models.Model):
    """One connection attempt. Denied attempts are recorded too; nothing is sent for them."""

    class Outcome(models.TextChoices):
        OPEN = "open", "Open"
        CLOSED = "closed", "Closed"
        FILTERED = "filtered", "No answer"
        DENIED = "denied", "Denied by the egress guard"
        ISSUE = "issue", "Issue confirmed"
        OK = "ok", "No issue"
        ERROR = "error", "Error"

    run = models.ForeignKey(TestRun, on_delete=models.CASCADE, related_name="probes")
    sent_at = models.DateTimeField(auto_now_add=True)
    ip = models.GenericIPAddressField(null=True, blank=True)
    hostname = models.CharField(max_length=253, blank=True)
    port = models.PositiveIntegerField(null=True, blank=True)
    action = models.CharField(max_length=40)
    level = models.PositiveSmallIntegerField(choices=Level.choices)
    outcome = models.CharField(max_length=8, choices=Outcome.choices)
    detail = models.CharField(max_length=255, blank=True)

    class Meta:
        ordering = ["sent_at", "pk"]

    def __str__(self) -> str:
        return f"{self.action} {self.ip}:{self.port} {self.outcome}"
