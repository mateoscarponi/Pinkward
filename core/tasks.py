from celery import shared_task

from .audit import purge_expired


@shared_task(name="core.purge_audit_events")
def purge_audit_events() -> int:
    """Apply the audit retention period every day, so it never depends on a separate cron job."""
    return purge_expired()
