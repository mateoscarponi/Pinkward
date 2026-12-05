"""Storing DMARC reports for an organization, and keeping its senders and findings current
(ADR 0012).

A report is stored only when its domain is, or is under, a domain the organization verified and
that is still verified. Anything else is counted and dropped before it is stored. Nothing in a
report is ever looked up.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import timedelta

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from core.audit import record as audit
from remediation import combinations
from scopes.models import Scope

from . import findings, path, reports
from .models import MailDomain, Record, Report, ReportImport
from .senders import analyze

logger = logging.getLogger(__name__)
MAX_ERRORS = 20


@dataclass
class Outcome:
    stored: Report | None = None
    duplicate: bool = False
    outside: bool = False


def verified_domain(organization, name: str) -> Scope | None:
    """The organization's verified domain that ``name`` is, or is under (the longest one)."""
    best = None
    for scope in Scope.objects.active().filter(organization=organization, kind=Scope.Kind.DOMAIN):
        if scope.contains_hostname(name) and (best is None or len(scope.value) > len(best.value)):
            best = scope
    return best


def ensure_domains(organization) -> list[MailDomain]:
    """A mail domain for every verified domain, so each one shows its path before any report."""
    for scope in Scope.objects.active().filter(organization=organization, kind=Scope.Kind.DOMAIN):
        MailDomain.objects.get_or_create(
            organization=organization, name=scope.value, defaults={"scope": scope}
        )
    return list(MailDomain.objects.filter(organization=organization).select_related("scope"))


def store(organization, parsed: reports.Report, *, imported_in=None, filename: str = "") -> Outcome:
    scope = verified_domain(organization, parsed.domain)
    if scope is None:
        return Outcome(outside=True)
    key = parsed.reporter_key
    if Report.objects.filter(
        organization=organization, reporter_key=key, report_id=parsed.report_id
    ).exists():
        return Outcome(duplicate=True)
    domain, _ = MailDomain.objects.get_or_create(
        organization=organization, name=parsed.domain, defaults={"scope": scope}
    )
    try:
        with transaction.atomic():
            report = Report.objects.create(
                organization=organization,
                domain=domain,
                reporter=parsed.reporter,
                reporter_email=parsed.reporter_email,
                reporter_key=key,
                report_id=parsed.report_id,
                begin=parsed.begin,
                end=parsed.end,
                policy=parsed.policy,
                messages=min(parsed.messages, 2**31 - 1),
                passed=min(parsed.passed, 2**31 - 1),
                rows=len(parsed.records),
                skipped_rows=parsed.skipped_rows,
                imported_in=imported_in,
                filename=filename[:200],
                received_at=timezone.now(),
            )
            Record.objects.bulk_create(
                (
                    Record(
                        report=report,
                        source_ip=row.source_ip,
                        count=row.count,
                        disposition=row.disposition,
                        dkim_aligned=row.dkim_aligned,
                        spf_aligned=row.spf_aligned,
                        passed=row.passed,
                        forwarded=row.forwarded,
                        reasons=row.reasons,
                        header_from=row.header_from,
                        envelope_from=row.envelope_from,
                        dkim=row.dkim,
                        signed_by=row.signed_by[0],
                        selector=row.signed_by[1],
                        spf_domain=row.spf_domain,
                        spf_result=row.spf_result,
                    )
                    for row in parsed.records
                ),
                batch_size=1000,
            )
    except IntegrityError:  # the same report, stored at the same moment by another import
        return Outcome(duplicate=True)
    changed = []
    if domain.scope_id != scope.pk:
        domain.scope = scope
        changed.append("scope")
    if domain.first_report_at is None or parsed.begin < domain.first_report_at:
        domain.first_report_at = parsed.begin
        changed.append("first_report_at")
    if domain.last_report_at is None or parsed.end > domain.last_report_at:
        domain.last_report_at = parsed.end
        changed.append("last_report_at")
    if changed:
        domain.save(update_fields=changed)
    return Outcome(stored=report)


def import_files(
    organization,
    files: list[tuple[str, bytes]],
    *,
    source: str = ReportImport.Source.UPLOAD,
    user=None,
    request=None,
) -> ReportImport:
    """Read every report in ``files`` (name, content) and store those of verified domains."""
    batch = ReportImport.objects.create(
        organization=organization, source=source, started_by=user, files=len(files)
    )
    errors, touched = [], set()
    for name, data in files:
        found, problems = reports.read(data, name)
        errors.extend(problems)
        for parsed in found:
            outcome = store(organization, parsed, imported_in=batch, filename=name)
            if outcome.stored is not None:
                batch.reports += 1
                batch.skipped_rows += parsed.skipped_rows
                touched.add(outcome.stored.domain_id)
            elif outcome.duplicate:
                batch.duplicates += 1
            else:
                batch.outside_scope += 1
    batch.errors = errors[:MAX_ERRORS]
    batch.save()
    if touched:
        refresh(organization, MailDomain.objects.filter(pk__in=touched))
    audit(
        "dmarc.import",
        request=request,
        actor=user,
        organization=organization,
        target=batch,
        source=source,
        files=batch.files,
        reports=batch.reports,
        duplicates=batch.duplicates,
        outside_scope=batch.outside_scope,
        errors=len(errors),
    )
    return batch


def overview(domain: MailDomain, *, now=None):
    """The analysis and the guided path of one domain."""
    now = now or timezone.now()
    analysis = analyze(domain, now=now)
    return analysis, path.build(domain, analysis, now=now)


def refresh(organization, domains=None, *, now=None) -> dict[str, int]:
    """Bring the findings of the organization's domains (or of ``domains``) in line with their
    reports and their current policy."""
    now = now or timezone.now()
    counts = {"domains": 0, "opened": 0, "reopened": 0, "resolved": 0}
    domains = (
        domains
        if domains is not None
        else MailDomain.objects.filter(organization=organization, last_report_at__isnull=False)
    )
    for domain in domains.select_related("scope", "organization"):
        analysis, guided = overview(domain, now=now)
        outcomes = findings.sync(domain, analysis, guided, when=now)
        counts["domains"] += 1
        for outcome in outcomes.values():
            if outcome in counts:
                counts[outcome] += 1
    if counts["domains"]:
        combinations.apply(organization)
    return counts


def purge(now=None) -> int:
    """Delete reports past ``DMARC_RETENTION_DAYS``: they hold the addresses that sent mail."""
    now = now or timezone.now()
    cutoff = now - timedelta(days=settings.DMARC_RETENTION_DAYS)
    _, deleted = Report.objects.filter(end__lt=cutoff).delete()
    return deleted.get(Report._meta.label, 0)


def refresh_all(now=None) -> int:
    """The daily job: every organization with reports, one failure at a time."""
    from orgs.models import Organization

    done = 0
    ids = (
        MailDomain.objects.filter(last_report_at__isnull=False)
        .values_list("organization_id", flat=True)
        .distinct()
    )
    for organization in Organization.objects.filter(pk__in=list(ids)):
        try:
            refresh(organization, now=now)
            done += 1
        except Exception:
            logger.exception("DMARC refresh failed for organization %s", organization.pk)
    return done
