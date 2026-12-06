"""Cloud checks in the background (ADR 0014): one account started from its page or by a retest,
and every connected account once a day."""

import logging

from celery import shared_task

from . import services
from .models import CloudCheck

logger = logging.getLogger(__name__)
CHECK_TIME_LIMIT = 15 * 60


@shared_task(
    name="cloud.check_account",
    time_limit=CHECK_TIME_LIMIT,
    soft_time_limit=CHECK_TIME_LIMIT - 60,
)
def check_account(check_id: int) -> str:
    check = CloudCheck.objects.filter(pk=check_id).select_related("account__organization").first()
    if check is None or check.status != CloudCheck.Status.RUNNING:
        return "missing"
    check = services.run_check(check)
    return check.status


@shared_task(name="cloud.check_accounts")
def check_accounts() -> str:
    """The daily job: every enabled account that is ready, one after the other."""
    counts = {"started": 0, "skipped": 0}
    for account in services.due_accounts():
        try:
            check = services.start_check(account, trigger=CloudCheck.Trigger.SCHEDULE)
        except services.CloudError:  # one is already running
            counts["skipped"] += 1
            continue
        check_account.delay(check.pk)
        counts["started"] += 1
    return f"started {counts['started']}, already running {counts['skipped']}"
