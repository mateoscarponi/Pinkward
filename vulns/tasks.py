from celery import shared_task
from django.conf import settings

from . import support
from .context import sync_context
from .sync import _ask_etag, kev_unchanged, link_products, sync_epss, sync_eu_kev, sync_kev


@shared_task(name="vulns.sync_vulnerability_context")
def sync_vulnerability_context() -> dict:
    """Refresh KEV, the CVE records and EPSS, then re-prioritise open findings."""
    from remediation.services import reprioritize

    kev, context, epss = sync_all()
    from remediation import end_of_support

    end_of_support.refresh_all()
    updated = reprioritize() if (kev.ok or epss.ok or context.records) else 0
    from remediation import kev_alerts

    alerts = kev_alerts.raise_alerts(kev.new_cves, kev.now_ransomware)
    kev_alerts.recheck_due()
    return {
        "kev": kev.records,
        "new_in_kev": len(kev.new_cves),
        "context": context.records,
        "epss": epss.records,
        "reprioritised": updated,
        "alerts": alerts,
    }


@shared_task(name="vulns.watch_kev")
def watch_kev() -> dict:
    """Every two hours: ask CISA whether its catalogue changed; when it did, do the daily sync now
    and alert whoever runs what is new. Alerts waiting for a testing window are looked at too."""
    from remediation import kev_alerts

    if kev_unchanged():
        return {"changed": False, "rechecked": kev_alerts.recheck_due()}
    return {"changed": True, **sync_vulnerability_context()}


def sync_all() -> tuple:
    """In this order: the flaws, what is known of each, then the chance of each being used."""
    kev = sync_kev(ask=_ask_etag)
    if settings.EU_KEV_URL:
        sync_eu_kev()
    if settings.SUPPORT_DATES_URL:
        support.sync()
    context = sync_context()
    link_products()  # the CVE records name products that CISA's catalogue leaves out
    return kev, context, sync_epss()
