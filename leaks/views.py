"""Leaked passwords: what other companies lost about people of this organization."""

from __future__ import annotations

from django.conf import settings
from django.contrib import messages
from django.core.exceptions import ValidationError
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from core.audit import record
from orgs.access import org_member_required
from orgs.models import Membership

from . import services
from .models import BreachList, LeakedLogins

ANALYST = Membership.Role.ANALYST


@require_GET
@org_member_required()
def overview(request):
    rows = services.overview(request.organization)
    leaks = [leak for row in rows for leak in row["leaks"] if leak.handled_on is None]
    return render(
        request,
        "leaks/overview.html",
        {
            "organization": request.organization,
            "rows": rows,
            "open": len(leaks),
            "infected": sum(leak.breach.from_infected_computers for leak in leaks),
            "list": BreachList.objects.first(),
            "list_is_on": bool(settings.BREACH_LIST_URL),
            "can_edit": request.membership.has_role(ANALYST),
        },
    )


@require_POST
@org_member_required(ANALYST)
def write_down(request):
    try:
        check = services.write_down(
            request.organization,
            domain=request.POST.get("domain", ""),
            text=request.POST.get("text", ""),
            user=request.user,
            request=request,
        )
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    else:
        messages.success(
            request, f"Written down for {check.domain}. Only the counts were kept, no address."
        )
    return redirect("leaks:overview", request.organization.slug)


@require_POST
@org_member_required(ANALYST)
def handled(request, leak_id):
    leak = get_object_or_404(LeakedLogins, check_of__organization=request.organization, pk=leak_id)
    done = leak.handled_on is None
    leak.handled_on = timezone.localdate() if done else None
    leak.handled_by = request.user if done else None
    leak.save(update_fields=["handled_on", "handled_by"])
    record(
        "leaks.handled" if done else "leaks.reopened",
        request=request,
        organization=request.organization,
        target=leak,
    )
    return redirect("leaks:overview", request.organization.slug)
