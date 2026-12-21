from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.db.models import Exists, OuterRef
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from core.audit import record
from inventory.models import visible
from knowledge.changes import is_recorded
from knowledge.deadlines import get_table
from knowledge.playbooks import for_finding
from knowledge.registry import definition
from orgs.access import org_member_required
from orgs.models import Membership
from reports import frameworks
from vulns import freshness

from . import intrusion, kev_alerts, lifecycle, prioritization, services, sla
from .forms import (
    AcceptanceDecisionForm,
    AcceptanceRequestForm,
    FindingActionForm,
    ResponseTargetsForm,
)
from .models import Finding, PlanStep, ResponseTargets, RiskAcceptance

ANALYST = Membership.Role.ANALYST
ADMIN = Membership.Role.ADMIN
# The filters of the findings list, by status and deadline.
FILTERS = {
    "active": "Open",
    "overdue": "Overdue",
    "due_soon": "Due soon",
    "pending": "Waiting for approval",
    "accepted": "Accepted",
    "resolved": "Resolved",
}


def visible_findings(organization):
    return Finding.objects.filter(visible("asset__"), organization=organization).select_related(
        "asset"
    )


def deadline_counts(organization, now=None) -> dict[str, int]:
    """Open findings past their deadline, and those due soon (the dashboard's counter)."""
    now = now or timezone.now()
    active = visible_findings(organization).filter(
        status__in=Finding.ACTIVE_STATUSES, due_at__isnull=False
    )
    counts = {"overdue": active.filter(due_at__lte=now).count(), "due_soon": 0}
    for finding in active.filter(due_at__gt=now):
        counts["due_soon"] += sla.state(finding, now) == sla.DUE_SOON
    return counts


def _filtered(organization, status: str, now):
    findings = visible_findings(organization)
    if status == "resolved":
        return findings.filter(status=Finding.Status.RESOLVED)
    if status == "accepted":
        return findings.filter(status=Finding.Status.ACCEPTED)
    findings = findings.filter(status__in=Finding.ACTIVE_STATUSES)
    if status == "pending":
        pending = RiskAcceptance.objects.filter(
            finding=OuterRef("pk"), status=RiskAcceptance.Status.PENDING
        )
        return findings.filter(Exists(pending))
    if status == "overdue":
        return findings.filter(due_at__lte=now)
    if status == "due_soon":
        return findings.filter(due_at__gt=now)  # narrowed to the last quarter below
    return findings


@require_GET
@org_member_required()
def finding_list(request):
    now = timezone.now()
    status = request.GET.get("status", "active")
    if status not in FILTERS:
        status = "active"
    findings = list(services.ranked(_filtered(request.organization, status, now)))
    if status == "due_soon":
        findings = [f for f in findings if sla.state(f, now) == sla.DUE_SOON]
    waiting = set(
        RiskAcceptance.objects.filter(
            finding__in=[f.pk for f in findings], status=RiskAcceptance.Status.PENDING
        ).values_list("finding_id", flat=True)
    )
    for finding in findings:
        finding.deadline = sla.describe(finding, now)
        finding.waiting = finding.pk in waiting
    return render(
        request,
        "remediation/finding_list.html",
        {
            "organization": request.organization,
            "findings": findings,
            "status": status,
            "filters": FILTERS,
            "counts": deadline_counts(request.organization, now),
            "data_sources": freshness.sources(),
        },
    )


@require_GET
@org_member_required()
def finding_detail(request, finding_id):
    finding = get_object_or_404(visible_findings(request.organization), pk=finding_id)
    playbook = for_finding(finding) if finding.is_active else None
    record("finding.viewed", request=request, organization=request.organization, target=finding)
    pending = lifecycle.pending_acceptance(finding)
    is_admin = request.membership.has_role(ADMIN)
    targets = sla.targets_for(request.organization)
    return render(
        request,
        "remediation/finding_detail.html",
        {
            "organization": request.organization,
            "finding": finding,
            "fingerprint": definition(finding.fingerprint_id),
            "frameworks": frameworks.for_finding(finding),
            "steps": finding.steps.all(),
            "deadline": sla.describe(finding),
            # Why it stands where it stands: points per input, chains, and its place in the list.
            "breakdown": prioritization.breakdown(finding.decision or {}),
            "combinations": (finding.decision or {}).get("combinations", []),
            "position": services.position(
                finding,
                visible_findings(request.organization).filter(status__in=Finding.ACTIVE_STATUSES),
            ),
            "targets": targets,
            "basis": sla.basis(finding, targets) if finding.due_at or finding.is_active else None,
            "needs_triage": bool(finding.triage)
            or (finding.is_active and intrusion.is_asked(finding, targets)),
            "playbook": playbook,
            "playbook_is_stale": bool(playbook and playbook.is_stale(timezone.localdate())),
            "triage_outcomes": services.TRIAGE_OUTCOMES,
            "pending": pending,
            "current": lifecycle.current_acceptance(finding),
            "acceptances": finding.acceptances.select_related("requested_by", "decided_by")[:10],
            "can_edit": request.membership.has_role(ANALYST),
            "can_admin": is_admin,
            # Two people: the requester can only withdraw, another administrator decides.
            "can_decide": bool(pending and is_admin and pending.requested_by_id != request.user.pk),
            "own_request": bool(pending and pending.requested_by_id == request.user.pk),
            "action_form": FindingActionForm(),
            "acceptance_form": AcceptanceRequestForm(),
            "vendor_access": _vendor_access(finding),
        },
    )


@require_POST
@org_member_required(ANALYST)
def alerts_seen(request):
    """Take the alerts about newly exploited flaws off the home page; the findings stay open."""
    alerts = kev_alerts.current(request.organization)
    for alert in alerts:
        alert.seen_by, alert.seen_at = request.user, timezone.now()
        alert.save(update_fields=["seen_by", "seen_at"])
    record(
        "finding.kev_alerts_seen",
        request=request,
        organization=request.organization,
        target=request.organization,
        alerts=len(alerts),
    )
    return redirect("orgs:dashboard", request.organization.slug)


def _vendor_access(finding) -> dict | None:
    """What the vendor access register says about ``finding`` (ADR 0018), or None."""
    from vendors.findings import on_finding_page

    return on_finding_page(finding)


@require_POST
@org_member_required(ANALYST)
def step_toggle(request, finding_id, step_id):
    finding = get_object_or_404(visible_findings(request.organization), pk=finding_id)
    step = get_object_or_404(PlanStep, pk=step_id, finding=finding)
    services.set_step(step, done=not step.done, user=request.user, request=request)
    return redirect("remediation:detail", request.organization.slug, finding.pk)


@require_POST
@org_member_required(ANALYST)
def finding_action(request, finding_id):
    finding = get_object_or_404(visible_findings(request.organization), pk=finding_id)
    form = FindingActionForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Unknown action.")
        return redirect("remediation:detail", request.organization.slug, finding.pk)
    action, note = form.cleaned_data["action"], form.cleaned_data["note"]
    if action == "report_fixed" and is_recorded(finding.fingerprint_id):
        messages.error(
            request,
            "This problem closes when the access is reviewed or ended in the vendor register.",
        )
        return redirect("remediation:detail", request.organization.slug, finding.pk)
    try:
        if action == "report_fixed":
            services.report_fixed(finding, user=request.user, note=note, request=request)
            messages.success(
                request, "Marked as fixed. It will be confirmed by the next complete snapshot."
            )
        else:
            if not request.membership.has_role(ADMIN):
                raise PermissionDenied
            services.reopen(finding, user=request.user, request=request)
            messages.success(request, "Finding reopened, with a new deadline.")
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    return redirect("remediation:detail", request.organization.slug, finding.pk)


@require_POST
@org_member_required(ANALYST)
def triage(request, finding_id):
    finding = get_object_or_404(visible_findings(request.organization), pk=finding_id)
    try:
        services.record_triage(
            finding,
            outcome=request.POST.get("outcome", ""),
            note=request.POST.get("note", ""),
            user=request.user,
            request=request,
        )
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    else:
        messages.success(request, "Recorded. It stays with this finding and its evidence.")
    return redirect("remediation:detail", request.organization.slug, finding.pk)


@require_POST
@org_member_required(ANALYST)
def acceptance_request(request, finding_id):
    finding = get_object_or_404(visible_findings(request.organization), pk=finding_id)
    form = AcceptanceRequestForm(request.POST)
    if not form.is_valid():
        messages.error(request, " ".join(e for errors in form.errors.values() for e in errors))
        return redirect("remediation:detail", request.organization.slug, finding.pk)
    try:
        lifecycle.request_acceptance(
            finding,
            user=request.user,
            reason=form.cleaned_data["reason"],
            expires_on=form.cleaned_data["expires_on"],
            request=request,
        )
        messages.success(request, "Request sent. A second administrator must approve it.")
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    return redirect("remediation:detail", request.organization.slug, finding.pk)


def _acceptance(request, finding_id, acceptance_id) -> RiskAcceptance:
    finding = get_object_or_404(visible_findings(request.organization), pk=finding_id)
    return get_object_or_404(finding.acceptances, pk=acceptance_id)


@require_POST
@org_member_required(ADMIN)
def acceptance_decide(request, finding_id, acceptance_id):
    acceptance = _acceptance(request, finding_id, acceptance_id)
    form = AcceptanceDecisionForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Unknown decision.")
        return redirect("remediation:detail", request.organization.slug, finding_id)
    try:
        if form.cleaned_data["decision"] == "approve":
            lifecycle.approve_acceptance(acceptance, approver=request.user, request=request)
            messages.success(request, f"Risk accepted until {acceptance.expires_on:%Y-%m-%d}.")
        else:
            lifecycle.reject_acceptance(
                acceptance, reviewer=request.user, note=form.cleaned_data["note"], request=request
            )
            messages.success(request, "Request rejected. The finding stays open.")
    except PermissionDenied as exc:
        messages.error(request, str(exc) or "You cannot decide on this request.")
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    return redirect("remediation:detail", request.organization.slug, finding_id)


@require_POST
@org_member_required(ANALYST)
def acceptance_withdraw(request, finding_id, acceptance_id):
    acceptance = _acceptance(request, finding_id, acceptance_id)
    try:
        lifecycle.withdraw_acceptance(acceptance, user=request.user, request=request)
        messages.success(request, "Request withdrawn.")
    except PermissionDenied as exc:
        messages.error(request, str(exc))
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    return redirect("remediation:detail", request.organization.slug, finding_id)


@require_http_methods(["GET", "POST"])
@org_member_required()
def response_targets(request):
    organization = request.organization
    current = ResponseTargets.objects.filter(organization=organization).first()
    can_edit = request.membership.has_role(ADMIN)
    if request.method == "POST":
        if not can_edit:
            raise PermissionDenied
        form = ResponseTargetsForm(
            request.POST, instance=current or ResponseTargets(organization=organization)
        )
        if form.is_valid():
            lifecycle.set_targets(
                organization, days=form.days(), user=request.user, request=request
            )
            messages.success(request, "Response targets saved; open deadlines moved.")
            return redirect("remediation:targets", organization.slug)
    else:
        form = ResponseTargetsForm(instance=current or ResponseTargets(organization=organization))
    return render(
        request,
        "remediation/targets.html",
        {
            "organization": organization,
            "form": form if can_edit else None,
            "targets": sla.targets_for(organization),
            "table": get_table(),
            "counts": deadline_counts(organization),
        },
        status=400 if request.method == "POST" else 200,
    )
