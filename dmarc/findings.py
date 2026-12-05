"""The two findings a domain's DMARC reports can open (ADR 0012).

* ``change:dmarc-spoofing:<domain>``: receivers delivered forged mail in the domain's name, from
  senders that are not the organization's, in the last 14 days. Rule
  ``forged-mail-delivered-without-enforcement`` raises it while the policy is not enforced.
* ``change:dmarc-sender-failing:<domain>``: a sender of the organization's fails DMARC. Rule
  ``own-mail-failing-under-enforcement`` raises it once receivers enforce the policy.

Both are prioritised by the model of ADR 0003 from their change type, live on the asset of the
verified domain, and close by themselves when the reports no longer show the problem.
"""

from __future__ import annotations

from django.utils import timezone

from inventory.models import Asset
from knowledge.changes import key_for
from knowledge.registry import definition
from remediation import services as remediation
from remediation.models import Finding, PlanStep

from .models import MailDomain
from .path import Path
from .senders import WINDOW_DAYS, Analysis, Sender

SPOOFING = "dmarc-spoofing"
FAILING = "dmarc-sender-failing"
SOURCE = "DMARC aggregate reports"


def key(kind: str, domain: MailDomain) -> str:
    return key_for(kind, str(domain.pk))


def _count(number: int, word: str) -> str:
    return f"{number:,} {word}{'' if number == 1 else 's'}"


def _names(senders: list[Sender], value) -> str:
    shown = [f"{sender.label} ({value(sender)})" for sender in senders[:3]]
    if len(senders) > 3:
        shown.append(f"{len(senders) - 3} more")
    return ", ".join(shown)


def spoofing_text(domain: MailDomain, analysis: Analysis, path: Path) -> str:
    forged = analysis.forged
    text = (
        f"In the last {WINDOW_DAYS} days, receivers delivered "
        f"{_count(analysis.forged_delivered, 'message')} with {domain.name} in the From line "
        f"that failed DMARC, from {_count(len(forged), 'sender')} that are not yours: "
        f"{_names(forged, lambda s: _count(s.delivered, 'message'))}."
    )
    if path.enforced:
        return text + " Your policy asks receivers to stop such mail; some delivered it anyway."
    return text + " Your policy does not ask receivers to stop it yet."


def failing_text(domain: MailDomain, analysis: Analysis, path: Path) -> str:
    failing = analysis.failing
    text = (
        f"In the last {WINDOW_DAYS} days, {_count(len(failing), 'sender')} of yours sent mail as "
        f"{domain.name} that failed DMARC: "
        f"{_names(failing, lambda s: f'{s.percent} % of {s.messages:,} passed')}."
    )
    if path.enforced:
        return text + " Receivers put that mail in spam or refuse it."
    return text + " Before you raise the policy, make each one pass."


def _domain_asset(domain: MailDomain, when) -> Asset | None:
    """The confirmed asset of the verified domain the reports are about."""
    scope = domain.scope
    if scope is None or not scope.is_active:
        return None
    asset, created = Asset.objects.get_or_create(
        organization=domain.organization,
        kind=Asset.Kind.DOMAIN,
        identifier=scope.value,
        defaults={
            "scope": scope,
            "status": Asset.Status.CONFIRMED,
            "discovered_via": "seed",
            "first_seen": when,
            "last_seen": when,
        },
    )
    if not created and (asset.scope_id is None or asset.status != Asset.Status.CONFIRMED):
        asset.scope, asset.status = scope, Asset.Status.CONFIRMED
        asset.save(update_fields=["scope", "status"])
    return None if asset.is_decoy else asset


def _open(domain: MailDomain, kind_id: str, text: str, enforced: bool, when) -> str | None:
    asset = _domain_asset(domain, when)
    kind = definition(key(kind_id, domain))
    if asset is None or kind is None:
        return None
    finding, created = Finding.objects.get_or_create(
        asset=asset,
        fingerprint_id=key(kind_id, domain),
        defaults={
            "organization": domain.organization,
            "title": kind.name,
            "first_seen": when,
            "last_seen": when,
            "opened_at": when,
        },
    )
    outcome = "opened" if created else "updated"
    if not created and finding.status == Finding.Status.RESOLVED:
        finding.status = Finding.Status.OPEN
        finding.resolved_at = None
        finding.resolution = ""
        finding.verified_fixed_at = None
        finding.reopened_count += 1
        finding.opened_at = when  # a fresh deadline from now on
        finding.overdue_since = None
        outcome = "reopened"
    finding.title = f"{kind.name}: {domain.name}"[:200]
    finding.last_seen = max(finding.last_seen, when)
    finding.change = {
        "type": kind_id,
        "subject": domain.name,
        "mail_domain": domain.pk,
        "text": text,
        "source": SOURCE,
        "detected_at": when.isoformat(),
        "signals": {"enforced": enforced},
    }
    remediation.assess(finding, asset, kind, reported_cves=[])
    finding.save()
    if created:
        PlanStep.objects.bulk_create(
            PlanStep(finding=finding, order=number, title=step.title, detail=step.detail)
            for number, step in enumerate(kind.steps(name=domain.name), start=1)
        )
    return outcome


def _close(domain: MailDomain, kind_id: str, reason: str, when) -> bool:
    finding = (
        Finding.objects.filter(
            organization=domain.organization,
            fingerprint_id=key(kind_id, domain),
            status__in=Finding.ACTIVE_STATUSES,
        )
        .order_by("-pk")
        .first()
    )
    if finding is None:
        return False
    finding.status = Finding.Status.RESOLVED
    finding.resolved_at = max(when, finding.first_seen)
    finding.resolution = reason[:255]
    finding.save(update_fields=["status", "resolved_at", "resolution", "updated_at"])
    return True


def sync(domain: MailDomain, analysis: Analysis, path: Path, *, when=None) -> dict[str, str]:
    """Open, refresh or close both findings of ``domain``. Returns what happened to each."""
    when = when or timezone.now()
    outcomes = {}
    if not analysis.reports:
        return outcomes  # no evidence either way: a finding neither opens nor closes
    if analysis.forged_delivered:
        text = spoofing_text(domain, analysis, path)
        outcomes[SPOOFING] = _open(domain, SPOOFING, text, path.enforced, when) or ""
    elif _close(
        domain,
        SPOOFING,
        f"No forged mail in your name was delivered in the last {WINDOW_DAYS} days.",
        when,
    ):
        outcomes[SPOOFING] = "resolved"
    if analysis.failing:
        text = failing_text(domain, analysis, path)
        outcomes[FAILING] = _open(domain, FAILING, text, path.enforced, when) or ""
    elif _close(
        domain,
        FAILING,
        f"Every sender of yours passed DMARC in the last {WINDOW_DAYS} days.",
        when,
    ):
        outcomes[FAILING] = "resolved"
    return outcomes
