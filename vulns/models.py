from django.db import models


class KevEntry(models.Model):
    """One entry of CISA's Known Exploited Vulnerabilities catalogue (research R4.1)."""

    cve_id = models.CharField(max_length=24, unique=True)
    vendor_project = models.CharField(max_length=200, blank=True)
    product = models.CharField(max_length=200, blank=True)
    vulnerability_name = models.CharField(max_length=300, blank=True)
    date_added = models.DateField()
    due_date = models.DateField(null=True, blank=True)
    short_description = models.TextField(blank=True)
    required_action = models.TextField(blank=True)
    known_ransomware_use = models.CharField(max_length=20, blank=True)

    class Meta:
        verbose_name = "KEV entry"
        verbose_name_plural = "KEV entries"
        ordering = ["-date_added"]

    def __str__(self) -> str:
        return self.cve_id


class EpssScore(models.Model):
    """FIRST EPSS probability of exploitation in the next 30 days (research R4.2)."""

    cve_id = models.CharField(max_length=24, unique=True)
    epss = models.FloatField()
    percentile = models.FloatField()
    score_date = models.DateField(null=True, blank=True)

    class Meta:
        verbose_name = "EPSS score"

    def __str__(self) -> str:
        return f"{self.cve_id}: {self.epss:.4f}"


class SyncRun(models.Model):
    class Source(models.TextChoices):
        KEV = "kev", "CISA KEV"
        EPSS = "epss", "FIRST EPSS"

    source = models.CharField(max_length=8, choices=Source.choices)
    started_at = models.DateTimeField(auto_now_add=True)
    ok = models.BooleanField(default=False)
    records = models.PositiveIntegerField(default=0)
    detail = models.CharField(max_length=255, blank=True)

    class Meta:
        ordering = ["-started_at"]

    def __str__(self) -> str:
        return f"{self.source} {self.started_at:%Y-%m-%d} ok={self.ok}"
