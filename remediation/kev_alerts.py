"""Tell an organization, within hours, that CISA added a flaw of something it runs.

A new entry in the catalogue of exploited flaws (KEV) is matched against the open findings by the
product and version behind each one (``remediation.services.assess``). Every match makes one alert,
once: it shows on the home page, goes by e-mail to the administrators, and, through the finding's
new priority, to the trackers and channels already connected. Then the service is looked at one
more time, within the signed rules, to read its version again. That look never closes a finding.
"""

from __future__ import annotations

import logging
from datetime import timedelta

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.mail import EmailMessage
from django.urls import reverse
from django.utils import timezone

from core.audit import record
from inventory.models import visible
from knowledge import versions
from orgs.models import Membership
from vulns.models import KevEntry

from .models import Finding, KevAlert

logger = logging.getLogger(__name__)

RECHECK_WITHIN = timedelta(days=7)  # past this, an ordinary test has looked at it already
SHOWN_FOR = timedelta(days=30)


def raise_alerts(new_cves, now_ransomware=()) -> int:
    """One alert per open finding and flaw, for the entries the last sync added or changed."""
    changed = dict.fromkeys(now_ransomware, KevAlert.Reason.RANSOMWARE)
    changed |= dict.fromkeys(new_cves, KevAlert.Reason.LISTED)
    if not changed:
        return 0
    raised: dict[int, list[KevAlert]] = {}
    findings = Finding.objects.filter(
        visible("asset__"), status__in=Finding.ACTIVE_STATUSES
    ).select_related("asset", "organization")
    for finding in findings.exclude(cves=[]).iterator():
        for cve in finding.cves:
            if cve["id"] not in changed or cve.get("version") == versions.FIXED:
                continue
            alert, created = KevAlert.objects.get_or_create(
                finding=finding,
                cve_id=cve["id"],
                reason=changed[cve["id"]],
                defaults={"organization": finding.organization},
            )
            if created:
                raised.setdefault(finding.organization_id, []).append(alert)
    for alerts in raised.values():
        _tell(alerts)
    return sum(len(alerts) for alerts in raised.values())


def _tell(alerts: list[KevAlert]) -> None:
    organization = alerts[0].organization
    admins = Membership.objects.filter(
        organization=organization, role=Membership.Role.ADMIN, user__is_active=True
    ).exclude(user__email="")
    to = sorted({membership.user.email for membership in admins.select_related("user")})
    emailed = bool(to) and settings.KEV_ALERT_EMAILS and not organization.is_training
    if emailed:
        try:
            EmailMessage(
                subject=f"{settings.PLATFORM_NAME}: attackers are using a flaw that may affect "
                f"{organization.name}"[:200],
                body=_body(organization, alerts),
                from_email=settings.DEFAULT_FROM_EMAIL,
                to=to,
            ).send()
        except Exception:  # the relay is down: the home page still says it
            logger.exception("KEV alert for organization %s could not be sent", organization.pk)
            emailed = False
    record(
        "finding.kev_alert",
        organization=organization,
        target=organization,
        cves=sorted({alert.cve_id for alert in alerts}),
        findings=len({alert.finding_id for alert in alerts}),
        emailed=len(to) if emailed else 0,
    )


def _body(organization, alerts) -> str:
    """No addresses: an e-mail travels through systems nobody here controls."""
    entries = KevEntry.objects.in_bulk({a.cve_id for a in alerts}, field_name="cve_id")
    by_cve: dict[str, list[KevAlert]] = {}
    for alert in alerts:
        by_cve.setdefault(alert.cve_id, []).append(alert)
    parts = []
    for cve, group in sorted(by_cve.items()):
        entry = entries.get(cve)
        sure = sum(alert.certain for alert in group)
        what = f"{cve}: {entry.vulnerability_name}" if entry else cve
        lines = [what]
        if group[0].reason == KevAlert.Reason.RANSOMWARE:
            lines.append("  Ransomware groups are now known to use it.")
        elif entry:
            lines.append(f"  Listed by CISA as used by attackers since {entry.date_added}.")
        lines.append(
            f"  Your services: {sure} affected, {len(group) - sure} that may be (we could not "
            "read the version)."
        )
        if entry and entry.required_action:
            lines.append(f"  What CISA asks for: {entry.required_action[:300]}")
        parts.append("\n".join(lines))
    base = (settings.PLATFORM_URL or "").rstrip("/")
    link = base + reverse("remediation:list", args=[organization.slug])
    return (
        "\n\n".join(parts) + f"\n\nSee which services and what to do: {link}\n\n"
        "You get this message because you are an administrator of the organization.\n"
    )


def current(organization, now=None) -> list[KevAlert]:
    """The alerts nobody has marked as seen, whose finding is still open and still concerned."""
    now = now or timezone.now()
    alerts = (
        KevAlert.objects.filter(
            visible("finding__asset__", now),
            organization=organization,
            seen_at=None,
            created_at__gte=now - SHOWN_FOR,
            finding__status__in=Finding.ACTIVE_STATUSES,
        )
        .select_related("finding__asset")
        .order_by("-created_at", "cve_id")
    )
    return [alert for alert in alerts if alert.concerned]


def recheck_due(now=None, *, limit: int = 20, **kwargs) -> int:
    """Look once more at the service behind each new alert, when its rules and window allow it."""
    from validation import engine
    from validation.models import Level, TestRun

    now = now or timezone.now()
    waiting = KevAlert.objects.filter(
        recheck_run=None,
        recheck_note="",
        created_at__gte=now - RECHECK_WITHIN,
        finding__status__in=Finding.ACTIVE_STATUSES,
    ).select_related("finding__asset__scope", "organization")
    done: dict[int, TestRun] = {}
    for alert in waiting.order_by("created_at")[: limit * 5]:
        finding, asset = alert.finding, alert.finding.asset
        if finding.pk not in done:
            why_not = ""
            if alert.organization.is_training:
                why_not = "Training data: nothing is sent."
            elif not asset.is_service or asset.scope is None or not asset.scope.is_active:
                why_not = "Not checked again: it is not a service of a verified network or domain."
            elif engine.policy_for(asset.scope).effective_level() < Level.SAFE_ACTIVE:
                why_not = "Not checked again: the rules of engagement for tests are not signed."
            if why_not:
                alert.recheck_note = why_not
                alert.save(update_fields=["recheck_note"])
                continue
            if not engine.policy_for(asset.scope).in_window(now):
                continue  # the next pass tries again
            if len(done) >= limit:
                break
            try:
                run = engine.start_run(
                    asset.scope, user=None, kind=TestRun.Kind.RECHECK, finding=finding
                )
            except ValidationError:
                continue
            done[finding.pk] = engine.execute_run(run, **kwargs)
        alert.recheck_run = done[finding.pk]
        alert.recheck_note = f"Checked again: {done[finding.pk].summary}"[:255]
        alert.save(update_fields=["recheck_run", "recheck_note"])
    return len(done)
