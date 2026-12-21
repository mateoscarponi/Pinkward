from django.db import models

from inventory.models import Asset
from orgs.models import Organization
from scopes.models import Scope


class CheckResult(models.Model):
    """The latest result of one posture check on one asset."""

    class Status(models.TextChoices):
        PASS = "pass", "Pass"
        WARN = "warn", "Needs attention"
        FAIL = "fail", "Fail"
        INFO = "info", "Information"
        ERROR = "error", "Could not check"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="posture_results"
    )
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name="posture_results")
    check_id = models.CharField(max_length=32)
    status = models.CharField(max_length=5, choices=Status.choices)
    summary = models.CharField(max_length=300)
    fix = models.TextField(blank=True)
    evidence = models.JSONField(default=dict, blank=True)
    checked_at = models.DateTimeField()
    first_failed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["asset__identifier", "check_id"]
        constraints = [
            models.UniqueConstraint(fields=["asset", "check_id"], name="one_result_per_check")
        ]

    def __str__(self) -> str:
        return f"{self.check_id} on {self.asset}: {self.status}"

    @property
    def definition(self):
        from .checks import CHECKS

        return CHECKS.get(self.check_id)

    @property
    def source_url(self) -> str:
        from .checks import SOURCES

        return SOURCES.get(self.definition.source, "") if self.definition else ""


class Certificate(models.Model):
    """A current certificate for the organization's own names, from the public logs or a server."""

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="certificates"
    )
    scope = models.ForeignKey(Scope, on_delete=models.CASCADE, related_name="certificates")
    issuer = models.CharField(max_length=120)  # the company
    serial = models.CharField(max_length=80)
    names = models.JSONField(default=list)  # only those under the scope; a wildcard without "*."
    not_before = models.DateTimeField()
    not_after = models.DateTimeField()

    class Meta:
        ordering = ["not_after"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "issuer", "serial"], name="unique_certificate"
            )
        ]

    def __str__(self) -> str:
        return f"{self.issuer} {self.serial[:12]}"

    @property
    def lifetime(self) -> int:
        """Days, rounded: some companies take a second off the last one."""
        return round((self.not_after - self.not_before).total_seconds() / 86400)
