from django.db import models

from inventory.models import Asset
from orgs.models import Organization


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
