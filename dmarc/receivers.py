"""Re-read the DMARC findings when the posture checks read a new DMARC record: whether the policy
is enforced changes their priority (ADR 0012)."""

import logging

from django.dispatch import receiver

from posture.signals import checks_finished

from . import services
from .models import MailDomain

logger = logging.getLogger(__name__)


@receiver(checks_finished)
def refresh_after_posture(sender, organization, results, checked_at, **kwargs):
    if not any(result.check_id == "dmarc" for result in results):
        return
    domains = MailDomain.objects.filter(organization=organization, last_report_at__isnull=False)
    if not domains.exists():
        return
    try:
        services.refresh(organization, domains)
    except Exception:  # the posture run itself must not fail because of the reports
        logger.exception("DMARC refresh after posture failed for organization %s", organization.pk)
