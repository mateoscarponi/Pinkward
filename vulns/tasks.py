from celery import shared_task

from .context import sync_context
from .sync import link_products, sync_epss, sync_kev


@shared_task(name="vulns.sync_vulnerability_context")
def sync_vulnerability_context() -> dict:
    """Refresh KEV, the CVE records and EPSS, then re-prioritise open findings."""
    from remediation.services import reprioritize

    kev, context, epss = sync_all()
    updated = reprioritize() if (kev.ok or epss.ok or context.records) else 0
    return {
        "kev": kev.records,
        "new_in_kev": len(kev.new_cves),
        "context": context.records,
        "epss": epss.records,
        "reprioritised": updated,
    }


def sync_all() -> tuple:
    """In this order: the flaws, what is known of each, then the chance of each being used."""
    kev, context = sync_kev(), sync_context()
    link_products()  # the CVE records name products that CISA's catalogue leaves out
    return kev, context, sync_epss()
