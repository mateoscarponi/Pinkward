"""Scheduled DMARC jobs (ADR 0012): the mailbox every hour, when one is configured, and once a
day the senders and findings of every domain with reports, as days leave the window."""

import logging

from celery import shared_task

from . import mailbox, services

logger = logging.getLogger(__name__)
MAILBOX_TIME_LIMIT = 15 * 60


@shared_task(
    name="dmarc.read_mailbox",
    time_limit=MAILBOX_TIME_LIMIT,
    soft_time_limit=MAILBOX_TIME_LIMIT - 60,
)
def read_mailbox() -> str:
    run = mailbox.read()
    if run is None:
        return "off"
    return f"{run.messages} messages, {run.reports} reports, {len(run.errors)} errors"


@shared_task(name="dmarc.refresh")
def refresh() -> str:
    deleted = services.purge()
    organizations = services.refresh_all()
    return f"{organizations} organizations refreshed, {deleted} old reports deleted"
