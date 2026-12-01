"""Give existing findings their deadline, and existing accepted risks an end date.

Risks accepted before acceptances needed a second person and an end date get one: they end 90
days after this migration, so each comes back for review once.
"""

from datetime import timedelta

from django.db import migrations
from django.utils import timezone

DEFAULT_DAYS = {"immediate": 3, "urgent": 14, "planned": 60, "monitor": None}
ACTIVE = ("open", "mitigated")
DECOY_NOTE = "Marked as a decoy by the owner."
LEGACY_REASON = "Accepted before acceptances needed a second person and an end date."
LEGACY_DAYS = 90


def forwards(apps, schema_editor):
    Finding = apps.get_model("remediation", "Finding")
    RiskAcceptance = apps.get_model("remediation", "RiskAcceptance")
    now = timezone.now()
    for finding in Finding.objects.all().iterator():
        finding.opened_at = finding.first_seen
        days = DEFAULT_DAYS.get(finding.priority)
        if finding.status in ACTIVE and days is not None:
            finding.due_at = finding.first_seen + timedelta(days=days)
        finding.save(update_fields=["opened_at", "due_at"])
        if finding.status == "accepted" and finding.status_note != DECOY_NOTE:
            RiskAcceptance.objects.create(
                finding=finding,
                reason=finding.status_note or LEGACY_REASON,
                expires_on=(now + timedelta(days=LEGACY_DAYS)).date(),
                status="approved",
                decided_at=finding.updated_at,
                decision_note=LEGACY_REASON,
            )


class Migration(migrations.Migration):
    dependencies = [("remediation", "0004_lifecycle")]

    operations = [migrations.RunPython(forwards, migrations.RunPython.noop)]
