from django.db import models

from orgs.models import Organization


class ScoreSnapshot(models.Model):
    """The organization's posture score on one day, so its evolution can be shown."""

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="score_snapshots"
    )
    day = models.DateField()
    score = models.PositiveSmallIntegerField()
    exposure_score = models.PositiveSmallIntegerField()
    posture_score = models.PositiveSmallIntegerField(null=True, blank=True)
    detection_score = models.PositiveSmallIntegerField(null=True, blank=True)
    open_findings = models.JSONField(default=dict)

    class Meta:
        ordering = ["day"]
        constraints = [
            models.UniqueConstraint(fields=["organization", "day"], name="one_score_per_day")
        ]

    def __str__(self) -> str:
        return f"{self.organization} {self.day}: {self.score}"
