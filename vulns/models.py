from django.db import models
from django.utils import timezone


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
    # CISA asks federal agencies to look for signs of an intrusion before patching (BOD 26-04).
    forensic_triage = models.BooleanField(default=False)
    notes = models.TextField(blank=True)
    cwes = models.JSONField(default=list, blank=True)
    first_seen_at = models.DateTimeField(default=timezone.now, editable=False)

    class Meta:
        verbose_name = "KEV entry"
        verbose_name_plural = "KEV entries"
        ordering = ["-date_added"]

    def __str__(self) -> str:
        return self.cve_id


class EuKevEntry(models.Model):
    """A flaw that ENISA and the EU's national teams confirmed attackers use (research R24.2)."""

    cve_id = models.CharField(max_length=24, unique=True)
    date_added = models.DateField()
    # {product id: true}: the products of the catalogue it is about.
    products = models.JSONField(default=dict, blank=True)

    class Meta:
        verbose_name = "EU KEV entry"
        verbose_name_plural = "EU KEV entries"
        ordering = ["-date_added", "-cve_id"]

    def __str__(self) -> str:
        return self.cve_id


class Lifecycle(models.Model):
    """The release lines of one product, and until when each gets fixes (``vulns.support``)."""

    product_id = models.CharField(max_length=64, unique=True)  # of knowledge/products.yaml
    name = models.CharField(max_length=64)  # at the source
    lines = models.JSONField(default=list)
    fetched_at = models.DateTimeField()

    def __str__(self) -> str:
        return self.product_id


class KevProduct(models.Model):
    """Which product of ``knowledge/products.yaml`` a KEV entry is about. Rebuilt on every sync."""

    entry = models.ForeignKey(KevEntry, on_delete=models.CASCADE, related_name="products")
    product_id = models.CharField(max_length=64, db_index=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["entry", "product_id"], name="one_link_per_product")
        ]

    def __str__(self) -> str:
        return f"{self.entry_id}: {self.product_id}"


class CveContext(models.Model):
    """What CISA's Vulnrichment says about a flaw of a product in the catalogue (R19.3)."""

    cve_id = models.CharField(max_length=24, unique=True)
    # SSVC decision points: "none", "poc" or "active"; empty or None when nobody assessed it.
    exploitation = models.CharField(max_length=8, blank=True)
    automatable = models.BooleanField(null=True)
    total_impact = models.BooleanField(null=True)
    # {product id: ranges for knowledge.versions.verdict}
    affected = models.JSONField(default=dict, blank=True)
    fetched_at = models.DateTimeField()

    class Meta:
        verbose_name = "CVE context"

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
        EU_KEV = "eu_kev", "ENISA EU KEV"
        LIFECYCLE = "support", "Support dates"
        EPSS = "epss", "FIRST EPSS"
        CONTEXT = "context", "CISA Vulnrichment"

    source = models.CharField(max_length=8, choices=Source.choices)
    started_at = models.DateTimeField(auto_now_add=True)
    ok = models.BooleanField(default=False)
    records = models.PositiveIntegerField(default=0)
    detail = models.CharField(max_length=255, blank=True)
    # KEV only: what this run added since the one before (empty on the first).
    new_cves = models.JSONField(default=list, blank=True)
    # KEV only: entries CISA has just tied to ransomware.
    now_ransomware = models.JSONField(default=list, blank=True)
    # The version mark of the file we read, to ask only whether it changed.
    etag = models.CharField(max_length=128, blank=True)

    class Meta:
        ordering = ["-started_at"]

    def __str__(self) -> str:
        return f"{self.source} {self.started_at:%Y-%m-%d} ok={self.ok}"
