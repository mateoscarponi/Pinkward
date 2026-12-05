from django.conf import settings
from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from core import ratelimit
from core.audit import record
from orgs.access import org_member_required
from orgs.models import Membership
from remediation.models import Finding
from remediation.views import visible_findings

from . import contacts, workflow
from .forms import NoticeActionForm, NoticeForm
from .models import Notice

ANALYST = Membership.Role.ANALYST
ADMIN = Membership.Role.ADMIN
ADMIN_ACTIONS = {"approve", "reject", "send"}


def _notifiable(organization):
    return visible_findings(organization).filter(
        status__in=Finding.ACTIVE_STATUSES, asset__is_decoy=False
    )


@require_GET
@org_member_required()
def notice_list(request):
    return render(
        request,
        "notices/list.html",
        {"organization": request.organization, "notices": request.organization.notices.all()},
    )


@require_GET
@org_member_required(ANALYST)
def contact_lookup(request, finding_id):
    finding = get_object_or_404(_notifiable(request.organization), pk=finding_id)
    lookalike_id = (finding.change or {}).get("lookalike")
    if finding.fingerprint_id.startswith(workflow.TAKEDOWN_PREFIX) and isinstance(
        lookalike_id, int
    ):
        # A look-alike's contacts are its registrar and host, never the look-alike itself.
        return redirect("lookalikes:takedown", request.organization.slug, lookalike_id)
    if not ratelimit.hit(
        f"contact-lookup:{request.organization.pk}",
        limit=settings.CONTACT_LOOKUPS_PER_HOUR,
        window_seconds=3600,
    ):
        messages.error(request, "Too many contact lookups; try again later.")
        return redirect("remediation:detail", request.organization.slug, finding.pk)
    asset = finding.asset
    # A named asset (a host name opened by surface monitoring) has no address of its own.
    hostname = asset.hostname or ("" if asset.is_service else asset.identifier)
    if request.organization.is_training:
        from . import training  # recorded answers: training names belong to someone else

        found = training.discover(ip=asset.ip or "", hostname=hostname)
    else:
        found = contacts.discover(ip=asset.ip or "", hostname=hostname)
    record(
        "notice.contacts_looked_up",
        request=request,
        organization=request.organization,
        target=finding,
    )
    return render(
        request,
        "notices/contacts.html",
        {"organization": request.organization, "finding": finding, "contacts": found},
    )


@require_http_methods(["GET", "POST"])
@org_member_required(ANALYST)
def notice_new(request):
    queryset = _notifiable(request.organization)
    chosen = queryset.none()
    if request.method == "POST":
        picked = [value for value in request.POST.getlist("findings") if value.isdigit()]
        chosen = queryset.filter(pk__in=picked)
        form = NoticeForm(request.POST, findings_queryset=queryset)
        if form.is_valid():
            try:
                notice = workflow.create_draft(
                    request.organization,
                    findings=form.cleaned_data["findings"],
                    recipient_email=form.cleaned_data["recipient_email"],
                    contact_source=form.cleaned_data["contact_source"],
                    contact_detail=form.cleaned_data["contact_detail"],
                    tlp=form.cleaned_data["tlp"],
                    note=form.cleaned_data["note"],
                    user=request.user,
                    request=request,
                )
            except ValidationError as exc:
                form.add_error(None, exc)
            else:
                messages.success(request, "Draft created. Review it, then submit it for approval.")
                return redirect("notices:detail", request.organization.slug, notice.pk)
    else:
        initial = {
            "recipient_email": request.GET.get("recipient", "")[:254],
            "contact_source": request.GET.get("source", Notice.ContactSource.MANUAL),
            "contact_detail": request.GET.get("detail", "")[:255],
        }
        finding_id = request.GET.get("finding", "")
        if finding_id.isdigit():
            chosen = initial["findings"] = queryset.filter(pk=int(finding_id))
        if _is_takedown(chosen):
            initial["tlp"] = Notice.Tlp.CLEAR  # abuse desks pass requests on
        form = NoticeForm(initial=initial, findings_queryset=queryset)
    return render(
        request,
        "notices/new.html",
        {"organization": request.organization, "form": form, "takedown": _is_takedown(chosen)},
    )


def _is_takedown(findings) -> bool:
    """Whether the chosen findings make a takedown request: look-alike domains only."""
    return (
        findings.exists()
        and not findings.exclude(fingerprint_id__startswith=workflow.TAKEDOWN_PREFIX).exists()
    )


@require_GET
@org_member_required()
def notice_detail(request, notice_id):
    notice = get_object_or_404(request.organization.notices, pk=notice_id)
    return render(
        request,
        "notices/detail.html",
        {
            "organization": request.organization,
            "notice": notice,
            "findings": notice.findings.select_related("asset"),
            "is_admin": request.membership.has_role(ADMIN),
            "is_analyst": request.membership.has_role(ANALYST),
            "is_author": notice.created_by_id == request.user.pk,
        },
    )


@require_POST
@org_member_required(ANALYST)
def notice_action(request, notice_id):
    notice = get_object_or_404(request.organization.notices, pk=notice_id)
    form = NoticeActionForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Unknown action.")
        return redirect("notices:detail", request.organization.slug, notice.pk)
    action = form.cleaned_data["action"]
    if action in ADMIN_ACTIONS and not request.membership.has_role(ADMIN):
        raise PermissionDenied
    handlers = {
        "submit": lambda: workflow.submit(notice, user=request.user, request=request),
        "approve": lambda: workflow.approve(notice, approver=request.user, request=request),
        "reject": lambda: workflow.reject(notice, reviewer=request.user, request=request),
        "send": lambda: workflow.send(notice, user=request.user, request=request),
        "acknowledge": lambda: workflow.acknowledge(notice, user=request.user, request=request),
        "cancel": lambda: workflow.cancel(notice, user=request.user, request=request),
    }
    try:
        handlers[action]()
        messages.success(request, f"Notice {notice.reference}: {notice.get_status_display()}.")
    except PermissionDenied:
        messages.error(request, "A different administrator must approve this notice.")
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    return redirect("notices:detail", request.organization.slug, notice.pk)
