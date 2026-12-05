"""The status of a look-alike and its finding (ADR 0010).

* A look-alike with an address or mail is *active* and has a finding on the domain it imitates,
  prioritised by the model of ADR 0003 from the change type ``lookalike-domain`` and raised by
  the combination rules that ask about its signals.
* Without an address or mail it is *watched*: listed, with no finding.
* After two DNS checks in a row without any record it is *gone* and its finding closes.
* A person can say it is theirs or harmless; that closes the finding. A harmless look-alike that
  gets a newer certificate, an address or mail servers it did not have becomes active again.
"""

from __future__ import annotations

from datetime import datetime

from django.utils import timezone
from django.utils.dateparse import parse_datetime

from inventory.models import Asset
from knowledge.changes import key_for
from knowledge.registry import definition
from remediation import services as remediation
from remediation.models import Finding, PlanStep

from .models import Lookalike

TYPE = "lookalike-domain"
GONE_AFTER_MISSES = 2
SOURCE = "certificate logs and DNS"
REASONS = {
    Lookalike.Status.GONE: "It no longer has DNS records: it was suspended, taken down or expired.",
    Lookalike.Status.QUIET: "It no longer has a web address or mail servers.",
}


def key(lookalike: Lookalike) -> str:
    return key_for(TYPE, str(lookalike.pk))


def derived_status(lookalike: Lookalike) -> str:
    """What its DNS facts say, before anyone decides."""
    if lookalike.dns_checked_at is None:
        active = lookalike.status == Lookalike.Status.ACTIVE
        return Lookalike.Status.ACTIVE if active else Lookalike.Status.QUIET
    if lookalike.registered:
        if lookalike.has_address or lookalike.has_mail:
            return Lookalike.Status.ACTIVE
        return Lookalike.Status.QUIET
    if lookalike.dns_misses >= GONE_AFTER_MISSES:
        return Lookalike.Status.GONE
    # One empty answer is not enough: lookups fail now and then.
    current = lookalike.status
    return current if current not in Lookalike.DECIDED else Lookalike.Status.QUIET


def signals(lookalike: Lookalike, *, recent: datetime) -> dict:
    newest = lookalike.newest_certificate_at
    return {
        "mail": lookalike.has_mail,
        "address": lookalike.has_address,
        "new_certificate": bool(newest and newest >= recent),
    }


def snapshot(lookalike: Lookalike) -> dict:
    """What it had when a person decided about it."""
    newest = lookalike.newest_certificate_at
    return {
        "newest_certificate_at": newest.isoformat() if newest else "",
        "newest_certificate_id": lookalike.newest_certificate_id,
        "mail": lookalike.has_mail,
        "address": lookalike.has_address,
    }


def new_activity(lookalike: Lookalike) -> str:
    """What a harmless look-alike did since it was marked, in words; "" for nothing."""
    before = lookalike.decided_signals or {}
    newest = parse_datetime(before.get("newest_certificate_at") or "")
    other = lookalike.newest_certificate_id != before.get("newest_certificate_id", "")
    if (
        lookalike.newest_certificate_at
        and other
        and (newest is None or lookalike.newest_certificate_at > newest)
    ):
        return "it got a new certificate"
    if lookalike.has_mail and not before.get("mail"):
        return "it got mail servers"
    if lookalike.has_address and not before.get("address"):
        return "it got a web address"
    return ""


def title_name(lookalike: Lookalike) -> str:
    """The name in a finding's title. Letters from another alphabet can look exactly like Latin
    ones, so a list that cannot highlight them also shows the punycode form."""
    if lookalike.is_idn:
        return f"{lookalike.display} ({lookalike.name})"
    return lookalike.name


def describe(lookalike: Lookalike) -> str:
    """One plain sentence for the finding's page."""
    text = f"{title_name(lookalike)} looks like {lookalike.imitates}: "
    text += f"{lookalike.explanation}."
    facts = []
    addresses = (lookalike.dns or {}).get("addresses") or []
    if lookalike.has_mail:
        facts.append("it can send or receive mail")
    if addresses:
        facts.append(f"it points to {', '.join(addresses[:3])}")
    if lookalike.newest_certificate_at:
        facts.append(f"its newest certificate is from {lookalike.newest_certificate_at:%Y-%m-%d}")
    if facts:
        text += " " + "; ".join(facts).capitalize() + "."
    return text


def _domain_asset(lookalike: Lookalike, when) -> Asset | None:
    """The confirmed asset of the verified domain the look-alike imitates."""
    scope = lookalike.scope
    if scope is None or not scope.is_active:
        return None
    asset, created = Asset.objects.get_or_create(
        organization=lookalike.organization,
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


def open_finding(lookalike: Lookalike, *, when, recent, note: str = "") -> str | None:
    """Open, refresh or reopen the look-alike's finding. Returns what happened."""
    asset = _domain_asset(lookalike, when)
    kind = definition(key(lookalike))
    if asset is None or kind is None:
        return None
    finding, created = Finding.objects.get_or_create(
        asset=asset,
        fingerprint_id=key(lookalike),
        defaults={
            "organization": lookalike.organization,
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
        finding.status_note = note
        outcome = "reopened"
    finding.title = f"{kind.name}: {title_name(lookalike)}"[:200]
    finding.last_seen = max(finding.last_seen, when)
    finding.change = {
        "type": TYPE,
        "subject": lookalike.name,
        "lookalike": lookalike.pk,
        "text": describe(lookalike),
        "source": SOURCE,
        "detected_at": when.isoformat(),
        "techniques": list(lookalike.techniques),
        "signals": signals(lookalike, recent=recent),
    }
    remediation.assess(finding, asset, kind, reported_cves=[])
    finding.save()
    if created:
        values = {
            "name": title_name(lookalike),
            "before": lookalike.imitates,
            "date": f"{lookalike.newest_certificate_at:%Y-%m-%d}"
            if lookalike.newest_certificate_at
            else "",
        }
        PlanStep.objects.bulk_create(
            PlanStep(finding=finding, order=number, title=step.title, detail=step.detail)
            for number, step in enumerate(kind.steps(**values), start=1)
        )
    if lookalike.finding_id != finding.pk:
        lookalike.finding = finding
        lookalike.save(update_fields=["finding"])
    return outcome


def close_finding(lookalike: Lookalike, reason: str, when) -> bool:
    finding = lookalike.finding
    if finding is None or finding.status not in Finding.ACTIVE_STATUSES:
        return False
    finding.status = Finding.Status.RESOLVED
    finding.resolved_at = max(when, finding.first_seen)
    finding.resolution = reason[:255]
    finding.save(update_fields=["status", "resolved_at", "resolution", "updated_at"])
    return True


def sync(lookalike: Lookalike, *, when=None, recent) -> str | None:
    """Bring the look-alike's status and finding in line with its facts. Returns what happened
    to the finding: opened, reopened, updated, resolved or None."""
    when = when or timezone.now()
    note = ""
    if lookalike.status == Lookalike.Status.HARMLESS:
        activity = new_activity(lookalike)
        if not activity:
            return None
        note = f"Marked harmless on {lookalike.decided_at:%Y-%m-%d}, then {activity}."
        lookalike.decision_note = ""
        lookalike.decided_signals = {}
    elif lookalike.status == Lookalike.Status.OURS:
        return None
    lookalike.status = derived_status(lookalike)
    lookalike.save(update_fields=["status", "decision_note", "decided_signals"])
    if lookalike.status == Lookalike.Status.ACTIVE:
        return open_finding(lookalike, when=when, recent=recent, note=note)
    reason = REASONS.get(lookalike.status, REASONS[Lookalike.Status.QUIET])
    return "resolved" if close_finding(lookalike, reason, when) else None


def notice_item(finding: Finding) -> dict | None:
    """What a takedown request says about the look-alike behind ``finding`` (notices)."""
    lookalike = Lookalike.objects.filter(finding=finding).first()
    if lookalike is None:
        return None
    dns = lookalike.dns or {}
    certificate = None
    if lookalike.newest_certificate_id:
        newest = lookalike.newest_certificate_at
        certificate = {
            "date": f"{newest:%Y-%m-%d}" if newest else "an unknown date",
            "issuer": lookalike.newest_certificate_issuer or "an unknown authority",
            "url": lookalike.certificate_url,
        }
    return {
        "name": lookalike.name,
        "display": lookalike.display or lookalike.name,
        "imitates": lookalike.imitates,
        "how": lookalike.explanation,
        "addresses": list(dns.get("addresses") or [])[:3],
        "mail": list(dns.get("mx") or [])[:3],
        "certificate": certificate,
        "first_seen": f"{lookalike.first_seen:%Y-%m-%d}",
    }
