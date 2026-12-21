from django.conf import settings
from django.db import models

from orgs.models import Organization


class CloudAccount(models.Model):
    """A cloud account an administrator connected, read with read-only credentials (ADR 0014).

    No credential is ever stored here: the platform's keys are in the environment, and a role is
    only named (its ARN) with the external ID the platform generated for it.
    """

    class Provider(models.TextChoices):
        AWS = "aws", "Amazon Web Services (AWS)"
        AZURE = "azure", "Microsoft Azure"
        GOOGLE = "gcp", "Google Cloud"

    class Access(models.TextChoices):
        ROLE = "role", "A read-only role that the platform assumes"
        KEYS = "keys", "The platform's own keys, which belong to this account"
        FILE = "file", "Lists that its owner uploads (ADR 0026)"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="cloud_accounts"
    )
    provider = models.CharField(max_length=8, choices=Provider.choices, default=Provider.AWS)
    account_id = models.CharField(
        max_length=64,
        help_text="The 12-digit AWS account number, the Azure subscription or the Google project.",
    )
    label = models.CharField(max_length=80, blank=True)
    access = models.CharField(max_length=4, choices=Access.choices, default=Access.ROLE)
    role_arn = models.CharField(max_length=600, blank=True)
    external_id = models.CharField(max_length=64, unique=True)
    regions = models.JSONField(
        default=list, blank=True, help_text="Regions to read; empty means every enabled region."
    )
    enabled = models.BooleanField(default=True)
    read_ai = models.BooleanField(
        default=False,
        help_text="Also read who can spend on AI models; needs more read permissions.",
    )
    verified_at = models.DateTimeField(
        null=True, blank=True, help_text="When the last connection test passed."
    )
    identity = models.CharField(
        max_length=300, blank=True, help_text="The identity AWS answered with at the last test."
    )
    last_error = models.CharField(max_length=300, blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["label", "account_id"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "provider", "account_id"], name="unique_cloud_account"
            )
        ]

    def __str__(self) -> str:
        return self.label or f"{self.get_provider_display()} {self.account_id}"

    @property
    def session_name(self) -> str:
        """How the platform's sessions appear in the account's own logs (CloudTrail)."""
        return f"pinkward-{self.pk}"


class CloudCheck(models.Model):
    """One read of a cloud account: what was called, what it found, and what changed."""

    class Trigger(models.TextChoices):
        SCHEDULE = "schedule", "Daily check"
        MANUAL = "manual", "Started by a person"
        TRAINING = "training", "Training data"
        UPLOAD = "upload", "Uploaded lists"

    class Status(models.TextChoices):
        RUNNING = "running", "Running"
        DONE = "done", "Done"
        PARTIAL = "partial", "Done, with gaps"
        FAILED = "failed", "Failed"

    account = models.ForeignKey(CloudAccount, on_delete=models.CASCADE, related_name="checks")
    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="cloud_checks"
    )
    trigger = models.CharField(max_length=8, choices=Trigger.choices)
    status = models.CharField(max_length=8, choices=Status.choices, default=Status.RUNNING)
    started_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    started_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    error = models.CharField(max_length=300, blank=True)
    counts = models.JSONField(default=dict, blank=True)
    # What the check read (see cloud.providers.base.Snapshot). Only the latest check of an
    # account keeps it; older ones keep their counts.
    snapshot = models.JSONField(default=dict, blank=True)
    findings_opened = models.PositiveIntegerField(default=0)
    findings_resolved = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ["-started_at", "-pk"]

    def __str__(self) -> str:
        return f"Check of {self.account} at {self.started_at:%Y-%m-%d %H:%M}"
