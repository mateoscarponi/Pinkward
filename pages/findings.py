"""The problems to fix that come from a page (ADR 0024).

One for signs that somebody changed the page and one for scripts nobody approved, per page. Their
text never carries a word of the page: it goes to other places (the assistant, tickets, chat) and
the page may be written by an attacker. The details stay on the web pages screen.
"""

from __future__ import annotations

from django.utils import timezone

from knowledge.changes import key_for
from knowledge.registry import definition
from monitoring.findings import asset_for
from remediation import services as remediation
from remediation.models import Finding, PlanStep

from .models import WatchedPage

TAMPERED = "page-tampered"
NEW_SCRIPT = "page-script-new"
TYPES = (TAMPERED, NEW_SCRIPT)
SOURCE = "the daily reading of your web pages"


def _text(page: WatchedPage, type_id: str, items: list) -> str:
    many = len(items) != 1
    if type_id == TAMPERED:
        what = f"{len(items)} sign{'s' if many else ''} that somebody may have changed it"
    else:
        what = f"{len(items)} script{'s' if many else ''} that nobody approved, or that changed"
    return f"{page} has {what}. Your web pages shows each one, so that you can say if it is yours."


def _asset(page: WatchedPage):
    """The page's host, or its proven domain while discovery has not listed the host yet."""
    names = [page.host] + [
        scope.value
        for scope in page.organization.scopes.active().filter(kind="domain")
        if scope.contains_hostname(page.host)
    ]
    return next(filter(None, (asset_for(page.organization, name) for name in names)), None)


def _open(page: WatchedPage, type_id: str, items: list, when) -> None:
    asset = _asset(page)
    if asset is None:
        return
    key = key_for(type_id, str(page.pk))
    kind = definition(key)
    finding, created = Finding.objects.get_or_create(
        organization=page.organization,
        fingerprint_id=key,
        defaults={
            "asset": asset,
            "title": f"{kind.name}: {page}"[:200],
            "first_seen": when,
            "last_seen": when,
            "opened_at": when,
        },
    )
    if finding.status == Finding.Status.RESOLVED:
        finding.mark_reopened(when)
    elif finding.status == Finding.Status.MITIGATED:
        finding.status = Finding.Status.OPEN
        finding.status_note = "Reported as fixed, but it still waits on your web pages."
    finding.asset = asset
    finding.last_seen = max(finding.last_seen, when)
    finding.change = {
        "type": type_id,
        "subject": page.host,
        "text": _text(page, type_id, items),
        "source": SOURCE,
        "web_page": page.pk,
        "detected_at": when.isoformat(),
    }
    remediation.assess(finding, asset, kind, reported_cves=[])
    finding.save()
    if created:
        PlanStep.objects.bulk_create(
            PlanStep(finding=finding, order=number, title=step.title, detail=step.detail)
            for number, step in enumerate(kind.steps(name=str(page)), start=1)
        )


def _close(page: WatchedPage, type_id: str, reason: str, when) -> None:
    for finding in Finding.objects.filter(
        organization=page.organization,
        fingerprint_id=key_for(type_id, str(page.pk)),
        status__in=(*Finding.ACTIVE_STATUSES, Finding.Status.ACCEPTED),
    ):
        finding.status = Finding.Status.RESOLVED
        finding.resolved_at = max(when, finding.first_seen)
        finding.resolution = reason
        finding.save(update_fields=["status", "resolved_at", "resolution", "updated_at"])


def sync(page: WatchedPage, reason: str, *, when=None) -> None:
    """Bring the page's two findings in line with its items. ``reason`` says why one closes."""
    when = when or timezone.now()
    alarms = [item for item in page.items.select_related("page") if item.is_alarm]
    for type_id in TYPES:
        items = [item for item in alarms if item.is_script == (type_id == NEW_SCRIPT)]
        if items:
            _open(page, type_id, items, when)
        else:
            _close(page, type_id, reason, when)


def close_all(page: WatchedPage, reason: str) -> None:
    for type_id in TYPES:
        _close(page, type_id, reason, timezone.now())
