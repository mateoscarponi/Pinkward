"""Tickets and chat: the list with the form to add an integration, one integration with its
tickets and messages, what people do with it, and the signed endpoint trackers write to
(ADR 0015)."""

from __future__ import annotations

from django.conf import settings
from django.contrib import messages
from django.db.models import Count, Q
from django.http import HttpResponse, HttpResponseForbidden, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from core import background, ratelimit
from orgs.access import org_member_required
from orgs.models import Membership
from remediation.models import Finding
from scopes.models import Scope

from . import content, kinds, services, sync, tasks, training
from . import secrets as env
from .models import Delivery, Integration, TicketLink

ANALYST = Membership.Role.ANALYST
ADMIN = Membership.Role.ADMIN
TESTS_PER_HOUR = 10
SENDS_PER_HOUR = 30
SIMULATIONS_PER_HOUR = 60
SHOWN_TICKETS = 100
SHOWN_MESSAGES = 25
MAX_INBOUND = 512 * 1024  # an issue event with a long description fits many times over
FIELDS = ("name", "repository", "site", "project", "issue_type", "url", "min_priority", "detail")

KINDS = (
    {
        "value": Integration.Kind.GITHUB,
        "label": "GitHub Issues",
        "does": "Opens an issue in a repository for each finding, and hears back when someone "
        "closes or reopens it.",
    },
    {
        "value": Integration.Kind.JIRA,
        "label": "Jira Cloud",
        "does": "Opens an issue in a Jira project for each finding, moves it to done when a "
        "retest verifies the fix, and hears back when someone moves it.",
    },
    {
        "value": Integration.Kind.SLACK,
        "label": "Slack channel",
        "does": "Posts new findings, higher priorities, verified fixes and reopenings in a "
        "channel. Slack cannot answer back.",
    },
    {
        "value": Integration.Kind.TEAMS,
        "label": "Microsoft Teams channel",
        "does": "Posts the same news as a card in a Teams channel, through a workflow. Teams "
        "cannot answer back.",
    },
    {
        "value": Integration.Kind.WEBHOOK,
        "label": "Signed webhook",
        "does": "Sends each change as a signed message to your own system, which can answer "
        "back the same way.",
    },
)


def _integration(request, integration_id) -> Integration:
    return get_object_or_404(Integration, organization=request.organization, pk=integration_id)


def receive_url(request, integration) -> str:
    path = reverse("integration_hook", args=[integration.reference])
    base = (settings.PLATFORM_URL or "").rstrip("/")
    return base + path if base else request.build_absolute_uri(path)


def _choices() -> dict:
    return {
        "kinds": KINDS,
        "priorities": [
            (value, label)
            for value, label in Finding.Priority.choices
            if value != Finding.Priority.MONITOR
        ],
        "details": Integration.Detail.choices,
    }


def _domains(organization) -> list[str]:
    return [
        scope.value
        for scope in Scope.objects.filter(organization=organization, kind=Scope.Kind.DOMAIN)
        if scope.is_active
    ]


def _state(integration) -> tuple[str, str]:
    """A badge and its words for the integration as it is now."""
    if not integration.enabled:
        return "neutral", "Turned off"
    if integration.paused_reason:
        return "fail", "Paused"
    if services.problems(integration):
        return "warn", "Not set up yet"
    if integration.is_waiting:
        return "info", "Waiting"
    if integration.last_error:
        return "warn", "Last message failed"
    if not integration.verified_at:
        return "monitor", "Not tested yet"
    return "ok", "Working"


# --- The list ----------------------------------------------------------------------------------


@require_GET
@org_member_required()
def overview(request):
    return _overview(request)


def _overview(request, form: dict | None = None, status: int = 200):
    organization = request.organization
    integrations = list(
        Integration.objects.filter(organization=organization).annotate(
            open_tickets=Count(
                "links", filter=Q(links__state=TicketLink.State.OPEN), distinct=True
            ),
            waiting=Count(
                "deliveries",
                filter=Q(deliveries__status=Delivery.Status.PENDING),
                distinct=True,
            ),
            failed=Count(
                "deliveries", filter=Q(deliveries__status=Delivery.Status.FAILED), distinct=True
            ),
        )
    )
    for integration in integrations:
        integration.badge, integration.state = _state(integration)
    return render(
        request,
        "integrations/overview.html",
        {
            "organization": organization,
            "integrations": integrations,
            "form": form
            or {"kind": Integration.Kind.GITHUB, "min_priority": Finding.Priority.URGENT},
            "can_add": request.membership.has_role(ADMIN),
            "domains": _domains(organization),
            "extra_hosts": sorted(settings.INTEGRATION_WEBHOOK_HOSTS),
            "limits": _limits(),
            **_choices(),
        },
        status=status,
    )


def _limits() -> dict:
    return {
        "new_per_run": sync.MAX_NEW_PER_RUN,
        "each_per_run": sync.MAX_SENT_EACH_PER_RUN,
        "each_per_hour": sync.MAX_SENT_EACH_PER_HOUR,
        "attempts": sync.MAX_ATTEMPTS,
        "longest_hours": sync.LONGEST_WAIT // 3600,
    }


@require_POST
@org_member_required(ADMIN)
def add(request):
    kind = request.POST.get("kind", "")
    data = {key: request.POST.get(key, "") for key in FIELDS}
    try:
        integration = services.create(
            request.organization, kind=kind, data=data, user=request.user, request=request
        )
    except services.IntegrationError as exc:
        messages.error(request, str(exc))
        return _overview(request, form={"kind": kind, **data}, status=400)
    if request.organization.is_training:
        messages.success(
            request,
            "Added. In a training organization nothing is sent: the answers are recorded. Test it, "
            "then press Send now.",
        )
    else:
        messages.success(
            request,
            "Added. Set the environment variables listed below on the server, then test it. "
            "Nothing is sent until they are set.",
        )
    return redirect("integrations:detail", request.organization.slug, integration.pk)


# --- One integration ---------------------------------------------------------------------------


@require_GET
@org_member_required()
def detail(request, integration_id):
    integration = _integration(request, integration_id)
    organization = request.organization
    links = integration.links.select_related("finding__asset").order_by(
        "-finding__priority_rank", "pk"
    )
    counts = {
        "open": integration.links.filter(state=TicketLink.State.OPEN).count(),
        "closed": integration.links.filter(state=TicketLink.State.CLOSED).count(),
        "waiting": integration.deliveries.filter(status=Delivery.Status.PENDING).count(),
        "failed": integration.deliveries.filter(status=Delivery.Status.FAILED).count(),
        "awaiting": integration.links.filter(
            awaiting_verification=True, finding__status=Finding.Status.MITIGATED
        ).count(),
    }
    can_admin = request.membership.has_role(ADMIN)
    badge, state = _state(integration)
    simulated = organization.is_training and integration.receives
    return render(
        request,
        "integrations/detail.html",
        {
            "organization": organization,
            "integration": integration,
            "badge": badge,
            "state": state,
            "problems": services.problems(integration),
            "variables": env.needed(integration),
            "receive_url": receive_url(request, integration) if integration.receives else "",
            "can_receive": env.can_receive(integration),
            "suggested_secret": services.suggested_secret()
            if can_admin and not organization.is_training
            else "",
            "links": links[:SHOWN_TICKETS],
            "link_total": integration.links.count(),
            "counts": counts,
            "deliveries": integration.deliveries.select_related("link__finding")[:SHOWN_MESSAGES],
            "events": integration.events.select_related("link")[:SHOWN_MESSAGES],
            "event_types": content.EVENT_TYPES,
            "can_admin": can_admin,
            "can_send": request.membership.has_role(ANALYST),
            "ready": sync.ready(integration) and not integration.is_waiting,
            "service": kinds.of(integration).service,
            "simulated": simulated,
            "changes": training.CHANGES,
            "sent_links": [link for link in links if link.state != TicketLink.State.PENDING][
                :SHOWN_TICKETS
            ]
            if simulated
            else [],
            "domains": _domains(organization),
            "limits": _limits(),
            "github_version": kinds.GITHUB_VERSION,
            **_choices(),
        },
    )


@require_POST
@org_member_required(ADMIN)
def test(request, integration_id):
    integration = _integration(request, integration_id)
    slug = request.organization.slug
    if not ratelimit.hit(
        f"integration-test:{integration.pk}", limit=TESTS_PER_HOUR, window_seconds=3600
    ):
        messages.error(request, "Too many tests of this integration this hour. Try again later.")
        return redirect("integrations:detail", slug, integration.pk)
    try:
        said = services.check_connection(integration, user=request.user, request=request)
    except services.IntegrationError as exc:
        messages.error(request, f"The test failed: {exc}")
    else:
        messages.success(request, f"The test passed. {said}")
    return redirect("integrations:detail", slug, integration.pk)


def _send_now(request, integration) -> bool:
    if not ratelimit.hit(
        f"integration-send:{integration.pk}", limit=SENDS_PER_HOUR, window_seconds=3600
    ):
        messages.error(request, "Sent many times this hour already. The sync runs every minute.")
        return False
    background.start(tasks.sync_one, integration.pk)
    return True


@require_POST
@org_member_required(ANALYST)
def send_now(request, integration_id):
    integration = _integration(request, integration_id)
    if not sync.ready(integration):
        messages.error(
            request,
            "Nothing can be sent now: the integration is turned off, paused or not set up.",
        )
    elif _send_now(request, integration):
        messages.success(
            request,
            "Sending what changed. This page shows the result in a few seconds; reload it.",
        )
    return redirect("integrations:detail", request.organization.slug, integration.pk)


@require_POST
@org_member_required(ADMIN)
def resume(request, integration_id):
    integration = _integration(request, integration_id)
    again = services.resume(integration, user=request.user, request=request)
    if sync.ready(integration):
        background.start(tasks.sync_one, integration.pk)
    messages.success(
        request,
        f"Trying again: {again} message{'s' if again != 1 else ''} that failed will be sent again."
        if again
        else "Trying again. Nothing had failed; new changes are sent as usual.",
    )
    return redirect("integrations:detail", request.organization.slug, integration.pk)


@require_POST
@org_member_required(ADMIN)
def update(request, integration_id):
    integration = _integration(request, integration_id)
    data = {key: request.POST.get(key, "") for key in FIELDS}
    try:
        services.update(
            integration,
            data=data,
            enabled=request.POST.get("enabled") == "on",
            user=request.user,
            request=request,
        )
    except services.IntegrationError as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, "Saved.")
    return redirect("integrations:detail", request.organization.slug, integration.pk)


@require_POST
@org_member_required(ADMIN)
def remove(request, integration_id):
    integration = _integration(request, integration_id)
    name, noun = integration.name, integration.ticket_noun
    services.remove(integration, user=request.user, request=request)
    messages.success(
        request,
        f"{name} was removed. Its {noun}s stay where they are; the platform no longer changes "
        "them. The activity record keeps what happened.",
    )
    return redirect("integrations:overview", request.organization.slug)


@require_POST
@org_member_required(ANALYST)
def send_finding(request, integration_id, finding_id):
    integration = _integration(request, integration_id)
    finding = get_object_or_404(Finding, organization=request.organization, pk=finding_id)
    try:
        services.send_finding(integration, finding, user=request.user, request=request)
    except services.IntegrationError as exc:
        messages.error(request, str(exc))
    else:
        if sync.ready(integration) and _send_now(request, integration):
            messages.success(request, f"Sending it to {integration.name}.")
        else:
            messages.success(
                request,
                f"Queued for {integration.name}. It goes out when the integration can send.",
            )
    return redirect("remediation:detail", request.organization.slug, finding.pk)


@require_POST
@org_member_required(ANALYST)
def simulate(request, integration_id):
    """Training only: what the tracker would send if someone changed a ticket there."""
    integration = _integration(request, integration_id)
    slug = request.organization.slug
    if not request.organization.is_training:
        messages.error(request, "Only training organizations simulate their tracker.")
        return redirect("integrations:detail", slug, integration.pk)
    change = request.POST.get("change", "")
    link = TicketLink.objects.filter(
        integration=integration, pk=request.POST.get("link") or 0
    ).first()
    if change not in training.CHANGES or link is None:
        messages.error(request, "Choose a ticket and what happens to it.")
        return redirect("integrations:detail", slug, integration.pk)
    if not ratelimit.hit(
        f"integration-simulate:{integration.pk}", limit=SIMULATIONS_PER_HOUR, window_seconds=3600
    ):
        messages.error(request, "Many simulations this hour already. Try again later.")
        return redirect("integrations:detail", slug, integration.pk)
    try:
        inbound, _ = training.simulate(
            integration, change, by=request.user.get_username(), link=link
        )
    except ValueError as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, f"{inbound.summary}. {inbound.note}")
    return redirect("integrations:detail", slug, integration.pk)


# --- What trackers send ------------------------------------------------------------------------


@csrf_exempt
@require_POST
def inbound(request, reference):
    """A signed message from GitHub, Jira or your own system about a ticket (ADR 0015, section 6).

    Nothing is read before the signature is checked with the integration's own secret, and a
    message can only report a fix or withdraw one: a retest decides whether a finding is fixed.
    """
    if not ratelimit.hit(f"integration-hook:{reference}", limit=120, window_seconds=60):
        return HttpResponse(status=429)
    integration = (
        Integration.objects.filter(reference=reference).select_related("organization").first()
    )
    if (
        integration is None
        or not integration.receives
        or not integration.enabled
        or integration.organization.is_training
    ):
        return HttpResponseForbidden()
    try:
        length = int(request.META.get("CONTENT_LENGTH") or 0)
    except ValueError:
        length = 0
    if length > MAX_INBOUND:
        return HttpResponse(status=413)
    body = request.body
    if len(body) > MAX_INBOUND:
        return HttpResponse(status=413)
    kind = kinds.of(integration)
    if not kind.verify(integration, body, request.headers):
        return HttpResponseForbidden()
    try:
        event = kind.parse(integration, body, request.headers)
    except kinds.BadMessage as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    recorded, new = sync.receive(integration, event)
    return JsonResponse({"outcome": recorded.outcome, "note": recorded.note, "new": new})
