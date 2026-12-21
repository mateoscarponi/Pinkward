"""Your web pages: which pages to read, what is in them, and who answers for it."""

from __future__ import annotations

from django.contrib import messages
from django.core.exceptions import ValidationError
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from core import background, ratelimit
from core.audit import record
from orgs.access import org_member_required
from orgs.models import Membership
from validation import engine
from validation.models import Level

from . import chatbots, services, tasks
from .models import Chatbot, WatchedPage

ANALYST = Membership.Role.ANALYST
READINGS_PER_HOUR = 6


def _rules(organization) -> list[dict]:
    """Each proven domain, and whether its signed rules let us read its pages."""
    rows = []
    for scope in services.proven_domains(organization):
        policy = engine.policy_for(scope)
        rows.append(
            {
                "scope": scope,
                "allowed": policy.effective_level() >= Level.SAFE_ACTIVE,
                "open": policy.in_window(),
                "hours": engine.window_text(policy),
            }
        )
    return rows


@require_GET
@org_member_required()
def overview(request):
    organization = request.organization
    rows = services.overview(organization)
    rules = _rules(organization)
    return render(
        request,
        "pages/overview.html",
        {
            "organization": organization,
            "rows": rows,
            "alarms": sum(row["alarms"] for row in rows),
            "waiting": sum(row["waiting"] for row in rows),
            "unread": sum(row["page"].read_at is None for row in rows),
            "rules": rules,
            "chatbots": organization.chatbots.count(),
            "can_read": organization.is_training or any(rule["allowed"] for rule in rules),
            "most_pages": services.MOST_PAGES,
            "can_edit": request.membership.has_role(ANALYST),
        },
    )


def _back(request):
    return redirect("pages:overview", request.organization.slug)


@require_POST
@org_member_required(ANALYST)
def add(request):
    try:
        page = services.add_page(
            request.organization,
            address=request.POST.get("address", ""),
            takes_payments=request.POST.get("takes_payments") == "on",
            user=request.user,
            request=request,
        )
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    else:
        messages.success(request, f"{page} is in the list. It is read with the next reading.")
    return _back(request)


@require_POST
@org_member_required(ANALYST)
def remove(request, page_id):
    page = get_object_or_404(WatchedPage, organization=request.organization, pk=page_id)
    services.remove_page(page, user=request.user, request=request)
    messages.success(request, f"{page} is no longer read. What was decided about it was deleted.")
    return _back(request)


@require_POST
@org_member_required(ANALYST)
def read(request):
    organization = request.organization
    rules = _rules(organization)
    allowed = [rule for rule in rules if rule["allowed"]]
    if not organization.is_training:
        if not allowed:
            messages.error(request, "First sign rules that allow tests at level 1 for a domain.")
            return _back(request)
        if not any(rule["open"] for rule in allowed):
            messages.error(request, f"Nothing was sent. {allowed[0]['hours']}")
            return _back(request)
    if not ratelimit.hit(
        f"pages:{organization.pk}", limit=READINGS_PER_HOUR, window_seconds=60 * 60
    ):
        messages.error(request, "The pages were read several times in an hour. Try again later.")
        return _back(request)
    services.add_home_pages(organization, request.user)
    record("pages.reading_started", request=request, organization=organization)
    background.start(tasks.read_pages, organization.pk, request.user.pk)
    messages.success(request, "Reading your pages. Come back in a minute or two.")
    return _back(request)


@require_POST
@org_member_required(ANALYST)
def decide(request, page_id):
    page = get_object_or_404(WatchedPage, organization=request.organization, pk=page_id)
    try:
        count = services.decide(
            page,
            item_ids=request.POST.getlist("item"),
            decision=request.POST.get("decision", ""),
            owner=request.POST.get("owner", ""),
            reason=request.POST.get("reason", ""),
            user=request.user,
            request=request,
        )
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    else:
        messages.success(request, f"Written down for {count} line{'s' if count != 1 else ''}.")
    return _back(request)


@require_GET
@org_member_required()
def chatbot_list(request):
    organization = request.organization
    return render(
        request,
        "pages/chatbots.html",
        {
            "organization": organization,
            "rows": chatbots.overview(organization),
            "pages_read": organization.watched_pages.exclude(read_at=None).count(),
            "can_edit": request.membership.has_role(ANALYST),
        },
    )


@require_POST
@org_member_required(ANALYST)
def chatbot_add(request):
    organization = request.organization
    try:
        chatbot = chatbots.add(
            organization, name=request.POST.get("name", ""), user=request.user, request=request
        )
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
        return redirect("pages:chatbots", organization.slug)
    return redirect("pages:chatbot", organization.slug, chatbot.pk)


@require_http_methods(["GET", "POST"])
@org_member_required(ANALYST)
def chatbot_check(request, chatbot_id):
    """The questions about one chatbot, for a person who can look at its settings."""
    organization = request.organization
    chatbot = get_object_or_404(Chatbot, organization=organization, pk=chatbot_id)
    vendors = {str(vendor.pk): vendor for vendor in organization.vendors.all()}
    if request.method == "POST":
        try:
            chatbots.check(
                chatbot,
                owner=request.POST.get("owner", ""),
                vendor=vendors.get(request.POST.get("vendor", "")),
                answers=request.POST,
                user=request.user,
                request=request,
            )
        except ValidationError as exc:
            messages.error(request, " ".join(exc.messages))
        else:
            messages.success(request, "Saved, with your name and today's date.")
            return redirect("pages:chatbots", organization.slug)
    return render(
        request,
        "pages/chatbot.html",
        {
            "organization": organization,
            "chatbot": chatbot,
            "answers": chatbots.answers_of(chatbot),
            "vendors": vendors.values(),
        },
    )


@require_POST
@org_member_required(ANALYST)
def chatbot_remove(request, chatbot_id):
    chatbot = get_object_or_404(Chatbot, organization=request.organization, pk=chatbot_id)
    try:
        chatbots.remove(chatbot, user=request.user, request=request)
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    else:
        messages.success(request, "It is no longer in the list.")
    return redirect("pages:chatbots", request.organization.slug)
