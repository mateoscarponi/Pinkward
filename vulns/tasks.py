from celery import shared_task

from .sync import sync_epss, sync_kev


@shared_task(name="vulns.sync_vulnerability_context")
def sync_vulnerability_context() -> dict:
    """Refresh KEV and EPSS, then re-prioritise open findings."""
    from remediation.services import reprioritize

    kev, epss = sync_kev(), sync_epss()
    updated = reprioritize() if (kev.ok or epss.ok) else 0
    return {"kev": kev.records, "epss": epss.records, "reprioritised": updated}
