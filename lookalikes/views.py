"""Look-alike domains: the list, one look-alike, a check started by a person, people's decisions
and the contacts for a takedown request (ADR 0010)."""

from django.conf import settings
from django.contrib import messages
from django.core.exceptions import ValidationError
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_POST

from core import background, ratelimit
from core.audit import record
from notices import contacts
from orgs.access import org_member_required
from orgs.models import Membership
from remediation.models import Finding

from . import services, tasks
from .findings import title_name
from .models import Lookalike, LookalikeCheck
from .variants import TECHNIQUES

ANALYST = Membership.Role.ANALYST
TABS = {
    "attention": ("Needs attention", (Lookalike.Status.ACTIVE,)),
    "watching": ("Watching", (Lookalike.Status.QUIET,)),
    "decided": ("Yours or harmless", Lookalike.DECIDED),
    "gone": ("Gone", (Lookalike.Status.GONE,)),
}


def _rank(lookalike) -> tuple:
    finding = lookalike.finding
    open_rank = finding.priority_rank if finding and finding.status != "resolved" else 0
    return (-open_rank, lookalike.imitates, lookalike.name)


def _techniques(lookalike) -> list[str]:
    return [TECHNIQUES.get(technique, technique) for technique in lookalike.techniques]


@require_GET
@org_member_required()
def lookalike_list(request):
    organization = request.organization
    everything = Lookalike.objects.filter(organization=organization)
    counts = {
        key: everything.filter(status__in=statuses).count() for key, (_, statuses) in TABS.items()
    }
    tab = request.GET.get("show", "")
    if tab not in TABS:
        tab = "watching" if not counts["attention"] and counts["watching"] else "attention"
    shown = sorted(
        everything.filter(status__in=TABS[tab][1]).select_related("finding", "decided_by"),
        key=_rank,
    )
    for lookalike in shown:
        lookalike.technique_labels = _techniques(lookalike)
    checks = list(
        LookalikeCheck.objects.filter(organization=organization).select_related("started_by")[:8]
    )
    unfinished = set(services.running(organization).values_list("pk", flat=True))
    for check in checks:
        check.is_running = check.pk in unfinished
    brands = [brand.domain for brand, _ in services.brands(organization)]
    return render(
        request,
        "lookalikes/list.html",
        {
            "organization": organization,
            "tabs": [(key, label, counts[key]) for key, (label, _) in TABS.items()],
            "tab": tab,
            "lookalikes": shown,
            "checks": checks,
            "running": bool(unfinished),
            "brands": brands,
            "can_check": request.membership.has_role(ANALYST) and bool(brands),
            "budget": settings.LOOKALIKE_MAX_CT_QUERIES,
            "recent_days": settings.LOOKALIKE_RECENT_CERTIFICATE_DAYS,
        },
    )


@require_POST
@org_member_required(ANALYST)
def check_now(request):
    organization = request.organization
    if not services.brands(organization):
        messages.error(request, "Verify a domain first: the check looks for names that imitate it.")
        return redirect("lookalikes:list", organization.slug)
    if services.running(organization).exists():
        messages.info(request, "A check is already running.")
        return redirect("lookalikes:list", organization.slug)
    check = LookalikeCheck.objects.create(
        organization=organization, trigger=LookalikeCheck.Trigger.MANUAL, started_by=request.user
    )
    record("lookalikes.started", request=request, organization=organization, target=check)
    background.start(tasks.check_organization, organization.pk, check.pk)
    messages.success(
        request,
        "Check started: the certificate logs first, then public DNS. Results appear here when it "
        "ends.",
    )
    return redirect("lookalikes:list", organization.slug)


def _lookalike(request, lookalike_id) -> Lookalike:
    return get_object_or_404(
        Lookalike.objects.select_related("finding", "decided_by", "scope"),
        organization=request.organization,
        pk=lookalike_id,
    )


@require_GET
@org_member_required()
def lookalike_detail(request, lookalike_id):
    lookalike = _lookalike(request, lookalike_id)
    finding = lookalike.finding
    takedowns = (
        finding.notices.order_by("-created_at") if finding is not None else Finding.objects.none()
    )
    return render(
        request,
        "lookalikes/detail.html",
        {
            "organization": request.organization,
            "lookalike": lookalike,
            "techniques": _techniques(lookalike),
            "dns": lookalike.dns or {},
            "finding": finding,
            "finding_open": finding is not None and finding.status in Finding.ACTIVE_STATUSES,
            "takedowns": takedowns,
            "can_edit": request.membership.has_role(ANALYST),
            "recent_days": settings.LOOKALIKE_RECENT_CERTIFICATE_DAYS,
        },
    )


@require_POST
@org_member_required(ANALYST)
def decide(request, lookalike_id):
    lookalike = _lookalike(request, lookalike_id)
    status = request.POST.get("status", "")
    try:
        services.decide(
            lookalike,
            status=status,
            user=request.user,
            note=request.POST.get("note", ""),
            request=request,
        )
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    else:
        if status == Lookalike.Status.OURS:
            messages.success(request, f"{title_name(lookalike)} is marked as yours.")
        else:
            messages.success(
                request,
                f"{title_name(lookalike)} is marked harmless. If it gets a new "
                "certificate, a web address or mail servers, it comes back by itself.",
            )
    return redirect("lookalikes:detail", request.organization.slug, lookalike.pk)


@require_POST
@org_member_required(ANALYST)
def watch_again(request, lookalike_id):
    lookalike = _lookalike(request, lookalike_id)
    services.watch_again(lookalike, user=request.user, request=request)
    messages.success(request, "It is watched again, like any other look-alike.")
    return redirect("lookalikes:detail", request.organization.slug, lookalike.pk)


@require_GET
@org_member_required(ANALYST)
def takedown(request, lookalike_id):
    """Who can take the look-alike down: asked to RDAP only, never to the look-alike."""
    organization = request.organization
    lookalike = _lookalike(request, lookalike_id)
    finding = lookalike.finding
    if finding is None or finding.status not in Finding.ACTIVE_STATUSES:
        messages.info(
            request, "A takedown request is for look-alikes that need attention right now."
        )
        return redirect("lookalikes:detail", organization.slug, lookalike.pk)
    if not ratelimit.hit(
        f"contact-lookup:{organization.pk}",
        limit=settings.CONTACT_LOOKUPS_PER_HOUR,
        window_seconds=3600,
    ):
        messages.error(request, "Too many contact lookups; try again later.")
        return redirect("lookalikes:detail", organization.slug, lookalike.pk)
    addresses = list((lookalike.dns or {}).get("addresses") or [])
    if organization.is_training:
        from .training import takedown_contacts  # recorded answers: nothing leaves

        found = takedown_contacts(lookalike.name, addresses)
    else:
        found = contacts.takedown_contacts(lookalike.name, addresses)
    record(
        "lookalike.takedown_contacts",
        request=request,
        organization=organization,
        target=lookalike,
        found=len(found),
    )
    return render(
        request,
        "lookalikes/takedown.html",
        {
            "organization": organization,
            "lookalike": lookalike,
            "finding": finding,
            "contacts": found,
        },
    )
