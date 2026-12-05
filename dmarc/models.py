from django.conf import settings
from django.db import models

from orgs.models import Organization
from scopes.models import Scope


class MailDomain(models.Model):
    """A domain whose DMARC reports the organization reads (ADR 0012): one of its verified
    domains, or a domain under one that publishes its own DMARC record."""

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="mail_domains"
    )
    scope = models.ForeignKey(
        Scope, null=True, blank=True, on_delete=models.SET_NULL, related_name="mail_domains"
    )
    name = models.CharField(max_length=253)
    first_report_at = models.DateTimeField(null=True, blank=True)
    last_report_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]
        constraints = [
            models.UniqueConstraint(fields=["organization", "name"], name="unique_mail_domain")
        ]

    def __str__(self) -> str:
        return self.name


class ReportImport(models.Model):
    """One upload, one read of the mailbox for this organization, or the training data."""

    class Source(models.TextChoices):
        UPLOAD = "upload", "Upload"
        MAILBOX = "mailbox", "Mailbox"
        TRAINING = "training", "Training data"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="dmarc_imports"
    )
    source = models.CharField(max_length=10, choices=Source.choices)
    started_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    files = models.PositiveIntegerField(default=0)
    reports = models.PositiveIntegerField(default=0, help_text="New reports stored.")
    duplicates = models.PositiveIntegerField(default=0)
    outside_scope = models.PositiveIntegerField(
        default=0, help_text="Reports about domains the organization has not verified: dropped."
    )
    skipped_rows = models.PositiveIntegerField(default=0)
    errors = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.get_source_display()} {self.created_at:%Y-%m-%d %H:%M}"


class Report(models.Model):
    """One aggregate report: what one receiver saw of one domain's mail over one period."""

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="dmarc_reports"
    )
    domain = models.ForeignKey(MailDomain, on_delete=models.CASCADE, related_name="reports")
    reporter = models.CharField(max_length=200)
    reporter_email = models.CharField(max_length=254, blank=True)
    reporter_key = models.CharField(max_length=254)
    report_id = models.CharField(max_length=200)
    begin = models.DateTimeField()
    end = models.DateTimeField()
    policy = models.JSONField(default=dict, blank=True, help_text="The policy the receiver saw.")
    messages = models.PositiveIntegerField(default=0)
    passed = models.PositiveIntegerField(default=0)
    rows = models.PositiveIntegerField(default=0)
    skipped_rows = models.PositiveIntegerField(default=0)
    imported_in = models.ForeignKey(
        ReportImport, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    filename = models.CharField(max_length=200, blank=True)
    received_at = models.DateTimeField()

    class Meta:
        ordering = ["-end", "reporter"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "reporter_key", "report_id"], name="unique_dmarc_report"
            )
        ]
        indexes = [models.Index(fields=["domain", "end"])]

    def __str__(self) -> str:
        return f"{self.reporter} {self.report_id}"

    @property
    def pass_rate(self) -> float | None:
        return self.passed / self.messages if self.messages else None


class Record(models.Model):
    """One row of a report: the messages from one address with the same results."""

    report = models.ForeignKey(Report, on_delete=models.CASCADE, related_name="records")
    source_ip = models.GenericIPAddressField()
    count = models.PositiveIntegerField()
    disposition = models.CharField(max_length=12, blank=True)
    dkim_aligned = models.BooleanField(default=False)
    spf_aligned = models.BooleanField(default=False)
    passed = models.BooleanField(default=False)
    forwarded = models.BooleanField(
        default=False, help_text="The receiver gave a reason for forwarded or mailing-list mail."
    )
    reasons = models.JSONField(default=list, blank=True)
    header_from = models.CharField(max_length=253)
    envelope_from = models.CharField(max_length=253, blank=True)
    dkim = models.JSONField(default=list, blank=True)
    signed_by = models.CharField(
        max_length=253, blank=True, help_text="Domain of the first DKIM signature that passed."
    )
    selector = models.CharField(max_length=100, blank=True)
    spf_domain = models.CharField(max_length=253, blank=True)
    spf_result = models.CharField(max_length=12, blank=True)

    def __str__(self) -> str:
        return f"{self.source_ip} x{self.count}"


class SenderDecision(models.Model):
    """A person's word on a sender of one domain: it is ours, or it is not."""

    class Verdict(models.TextChoices):
        OURS = "ours", "Yours"
        NOT_OURS = "not_ours", "Not yours"

    domain = models.ForeignKey(MailDomain, on_delete=models.CASCADE, related_name="decisions")
    sender = models.CharField(max_length=300)
    verdict = models.CharField(max_length=10, choices=Verdict.choices)
    note = models.CharField(max_length=300, blank=True)
    decided_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    decided_at = models.DateTimeField()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["domain", "sender"], name="one_decision_per_sender")
        ]

    def __str__(self) -> str:
        return f"{self.sender}: {self.verdict}"


class MailboxRun(models.Model):
    """One read of the DMARC mailbox. It serves every organization, so pages show only when it
    ran and whether it worked; the counts are for operators."""

    started_at = models.DateTimeField()
    finished_at = models.DateTimeField(null=True, blank=True)
    messages = models.PositiveIntegerField(default=0)
    attachments = models.PositiveIntegerField(default=0)
    reports = models.PositiveIntegerField(default=0, help_text="Reports stored, all organizations.")
    duplicates = models.PositiveIntegerField(default=0)
    unmatched = models.PositiveIntegerField(
        default=0, help_text="Reports about a domain no organization verified: dropped."
    )
    errors = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-started_at"]

    def __str__(self) -> str:
        return f"Mailbox {self.started_at:%Y-%m-%d %H:%M}"
