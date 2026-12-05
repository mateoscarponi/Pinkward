"""Mail in your name: the domains, their senders and guided path, uploads, people's decisions
and one report (ADR 0012)."""

import re

from django.conf import settings
from django.contrib import messages
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from core import ratelimit
from core.audit import record
from orgs.access import org_member_required
from orgs.models import Membership
from remediation.models import Finding

from . import findings, mailbox, services
from .models import MailboxRun, MailDomain, Report, ReportImport, SenderDecision
from .senders import DECISION_SHARE, PASSING_RATE, WINDOW_DAYS

ANALYST = Membership.Role.ANALYST
UPLOADS_PER_HOUR = 30
SENDER_KEY = re.compile(r"^(ip|dkim|spf):[a-z0-9.:/_-]{1,290}$")


def _settings() -> dict:
    return {
        "window": WINDOW_DAYS,
        "passing": int(PASSING_RATE * 100),
        "decision_share": int(DECISION_SHARE * 100),
        "max_files": settings.DMARC_MAX_FILES_PER_UPLOAD,
        "max_megabytes": settings.DMARC_MAX_FILE_BYTES // (1024 * 1024),
        "retention": settings.DMARC_RETENTION_DAYS,
    }


@require_GET
@org_member_required()
def overview(request):
    organization = request.organization
    rows = []
    for domain in services.ensure_domains(organization):
        if domain.scope is None or not domain.scope.is_active:
            continue
        analysis, guided = services.overview(domain)
        rows.append({"domain": domain, "analysis": analysis, "path": guided})
    imports = list(
        ReportImport.objects.filter(organization=organization).select_related("started_by")[:8]
    )
    return render(
        request,
        "dmarc/overview.html",
        {
            "organization": organization,
            "rows": rows,
            "imports": imports,
            "can_upload": request.membership.has_role(ANALYST) and bool(rows),
            "mailbox_on": mailbox.configured(),
            "last_run": MailboxRun.objects.first() if mailbox.configured() else None,
            "limits": _settings(),
        },
    )


@require_POST
@org_member_required(ANALYST)
def upload(request):
    organization = request.organization
    back = redirect("dmarc:overview", organization.slug)
    files = request.FILES.getlist("reports")
    if not files:
        messages.error(request, "Choose at least one report file (XML, .gz or .zip).")
        return back
    if len(files) > settings.DMARC_MAX_FILES_PER_UPLOAD:
        messages.error(
            request,
            f"Upload at most {settings.DMARC_MAX_FILES_PER_UPLOAD} files at a time.",
        )
        return back
    if not ratelimit.hit(
        f"dmarc-upload:{organization.pk}", limit=UPLOADS_PER_HOUR, window_seconds=3600
    ):
        messages.error(request, "Too many uploads in the last hour. Try again later.")
        return back
    # Never more than one byte past the limit is read: a larger file is refused by the parser.
    contents = [(f.name or "", f.read(settings.DMARC_MAX_FILE_BYTES + 1)) for f in files]
    batch = services.import_files(organization, contents, user=request.user, request=request)
    parts = [f"{batch.reports} new report{'' if batch.reports == 1 else 's'} stored"]
    if batch.duplicates:
        parts.append(f"{batch.duplicates} already here")
    if batch.outside_scope:
        parts.append(f"{batch.outside_scope} about domains you have not verified, not stored")
    text = "; ".join(parts) + "."
    if batch.errors:
        text += f" {len(batch.errors)} could not be read: " + " ".join(batch.errors[:3])
        messages.warning(request, text)
    else:
        messages.success(request, text)
    return back


def _domain(request, domain_id) -> MailDomain:
    domain = get_object_or_404(
        MailDomain.objects.select_related("scope"),
        organization=request.organization,
        pk=domain_id,
    )
    if domain.scope is None or not domain.scope.is_active:
        raise Http404("This domain is no longer verified.")
    return domain


@require_GET
@org_member_required()
def domain_detail(request, domain_id):
    organization = request.organization
    domain = _domain(request, domain_id)
    analysis, guided = services.overview(domain)
    keys = [findings.key(findings.SPOOFING, domain), findings.key(findings.FAILING, domain)]
    open_findings = Finding.objects.filter(
        organization=organization, fingerprint_id__in=keys, status__in=Finding.ACTIVE_STATUSES
    ).order_by("-priority_rank")
    return render(
        request,
        "dmarc/domain.html",
        {
            "organization": organization,
            "domain": domain,
            "analysis": analysis,
            "path": guided,
            "reports": domain.reports.order_by("-end", "reporter")[:20],
            "findings": open_findings,
            "can_decide": request.membership.has_role(ANALYST),
            "limits": _settings(),
        },
    )


@require_POST
@org_member_required(ANALYST)
def decide(request, domain_id):
    organization = request.organization
    domain = _domain(request, domain_id)
    sender = request.POST.get("sender", "").strip().lower()
    verdict = request.POST.get("verdict", "")
    note = " ".join(request.POST.get("note", "").split())[:300]
    page = reverse("dmarc:domain", args=[organization.slug, domain.pk]) + "#senders"
    if not SENDER_KEY.match(sender) or verdict not in (*SenderDecision.Verdict.values, "clear"):
        messages.error(request, "That decision could not be read.")
        return redirect(page)
    if verdict == "clear":
        SenderDecision.objects.filter(domain=domain, sender=sender).delete()
    else:
        SenderDecision.objects.update_or_create(
            domain=domain,
            sender=sender,
            defaults={
                "verdict": verdict,
                "note": note,
                "decided_by": request.user,
                "decided_at": timezone.now(),
            },
        )
    record(
        "dmarc.sender_decided",
        request=request,
        organization=organization,
        target=domain,
        sender=sender,
        verdict=verdict,
    )
    services.refresh(organization, MailDomain.objects.filter(pk=domain.pk))
    words = {"ours": "marked as yours", "not_ours": "marked as not yours", "clear": "undecided"}
    messages.success(request, f"Sender {words[verdict]}. The path and the findings were updated.")
    return redirect(page)


@require_GET
@org_member_required()
def report_detail(request, report_id):
    report = get_object_or_404(
        Report.objects.select_related("domain__scope", "imported_in__started_by"),
        organization=request.organization,
        pk=report_id,
    )
    if report.domain.scope is None or not report.domain.scope.is_active:
        raise Http404("This domain is no longer verified.")
    return render(
        request,
        "dmarc/report.html",
        {
            "organization": request.organization,
            "report": report,
            "rows": report.records.order_by("-count", "source_ip")[:500],
        },
    )
