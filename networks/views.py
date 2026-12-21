"""Find my networks: the candidates, one candidate with its evidence, a search started by a
person, and an administrator's check that adds a proven block (ADR 0011)."""

import ipaddress

from django.conf import settings
from django.contrib import messages
from django.core.exceptions import ValidationError
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_POST

from core import background, ratelimit
from core.audit import record
from orgs.access import org_member_required
from orgs.models import Membership
from scopes.models import Scope

from . import routes, services, tasks
from .models import NetworkCandidate, NetworkSearch

ANALYST = Membership.Role.ANALYST
ADMIN = Membership.Role.ADMIN
SEARCHES_PER_HOUR = 10
# The order of the list: what can be added first, then what is already yours, then the rest.
STATUS_ORDER = {
    NetworkCandidate.Status.CANDIDATE: 0,
    NetworkCandidate.Status.NOT_PROVEN: 1,
    NetworkCandidate.Status.VERIFIED: 2,
    NetworkCandidate.Status.TOO_LARGE: 3,
    NetworkCandidate.Status.SHARED: 4,
}
CONDITIONS = {
    "size": "Small enough to prove",
    "not shared": "Not a shared provider",
    "registry": "The registry names you",
    "reverse DNS": "Reverse DNS points to your domains",
}


def _sorted(candidates) -> list[NetworkCandidate]:
    return sorted(
        candidates,
        key=lambda c: (STATUS_ORDER.get(c.status, 9), c.version, ipaddress.ip_network(c.network)),
    )


@require_GET
@org_member_required()
def network_list(request):
    organization = request.organization
    candidates = _sorted(NetworkCandidate.objects.filter(organization=organization))
    for candidate in candidates:
        candidate.scope = _scope_of(candidate)
    searches = list(
        NetworkSearch.objects.filter(organization=organization).select_related("started_by")[:8]
    )
    unfinished = set(services.running(organization).values_list("pk", flat=True))
    for search in searches:
        search.is_running = search.pk in unfinished
    has_scopes = organization.scopes.active().exists()
    counts = dict.fromkeys(STATUS_ORDER, 0)
    for candidate in candidates:
        counts[candidate.status] = counts.get(candidate.status, 0) + 1
    return render(
        request,
        "networks/list.html",
        {
            "organization": organization,
            "candidates": candidates,
            "counts": counts,
            "routes": routes.visible(organization),
            "routes_on": bool(settings.ROUTE_AUTHORIZATIONS_URL) or organization.is_training,
            "searches": searches,
            "running": bool(unfinished),
            "has_scopes": has_scopes,
            "can_search": request.membership.has_role(ANALYST) and has_scopes,
            "can_verify": request.membership.has_role(ADMIN),
            "announced": settings.NETWORK_ANNOUNCED_PREFIXES,
            "limits": {
                "addresses": services.MAX_ADDRESSES,
                "registry": services.MAX_REGISTRY_LOOKUPS,
                "asns": services.MAX_ASNS,
                "prefixes": services.MAX_PREFIXES,
                "sample": services.SAMPLE,
                "confirmed": services.MIN_CONFIRMED,
            },
        },
    )


@require_POST
@org_member_required(ANALYST)
def search_now(request):
    organization = request.organization
    if not organization.scopes.active().exists():
        messages.error(request, "Verify a domain or a network first: the search starts from them.")
        return redirect("networks:list", organization.slug)
    if services.running(organization).exists():
        messages.info(request, "A search is already running.")
        return redirect("networks:list", organization.slug)
    if not ratelimit.hit(
        f"network-search:{organization.pk}", limit=SEARCHES_PER_HOUR, window_seconds=3600
    ):
        messages.error(request, "Too many searches this hour. The weekly monitoring runs one too.")
        return redirect("networks:list", organization.slug)
    search = NetworkSearch.objects.create(
        organization=organization, trigger=NetworkSearch.Trigger.MANUAL, started_by=request.user
    )
    record("networks.started", request=request, organization=organization, target=search)
    background.start(tasks.search_organization, organization.pk, search.pk)
    messages.success(
        request,
        "Search started: registry and routing records for the addresses you already have. "
        "Results appear here when it ends.",
    )
    return redirect("networks:list", organization.slug)


def _scope_of(candidate: NetworkCandidate) -> Scope | None:
    """The verified network that holds a verified candidate (itself, or a larger one)."""
    if candidate.status != NetworkCandidate.Status.VERIFIED:
        return None
    return services.verified_network(
        candidate.organization, ipaddress.ip_network(candidate.network)
    )


def _candidate(request, candidate_id) -> NetworkCandidate:
    return get_object_or_404(NetworkCandidate, organization=request.organization, pk=candidate_id)


@require_GET
@org_member_required()
def network_detail(request, candidate_id):
    candidate = _candidate(request, candidate_id)
    organization = request.organization
    scope = _scope_of(candidate)
    evidence = candidate.evidence or {}
    conditions = [
        {**condition, "label": CONDITIONS.get(condition.get("name"), condition.get("name"))}
        for condition in evidence.get("conditions", [])
    ]
    policy = getattr(scope, "testing_policy", None) if scope else None
    return render(
        request,
        "networks/detail.html",
        {
            "organization": organization,
            "candidate": candidate,
            "scope": scope,
            "policy": policy,
            "conditions": conditions,
            "reverse_names": evidence.get("reverse_names", []),
            "can_verify": request.membership.has_role(ADMIN)
            and candidate.status
            in (NetworkCandidate.Status.CANDIDATE, NetworkCandidate.Status.NOT_PROVEN),
            "limits": {"sample": services.SAMPLE, "confirmed": services.MIN_CONFIRMED},
        },
    )


@require_POST
@org_member_required(ADMIN)
def verify(request, candidate_id):
    candidate = _candidate(request, candidate_id)
    organization = request.organization
    if not ratelimit.hit(
        f"network-check:{candidate.pk}",
        limit=settings.OWNERSHIP_CHECKS_PER_HOUR,
        window_seconds=3600,
    ):
        messages.error(request, "Too many checks of this network this hour. Try again later.")
        return redirect("networks:detail", organization.slug, candidate.pk)
    try:
        result = services.verify(candidate, user=request.user, request=request)
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
        return redirect("networks:detail", organization.slug, candidate.pk)
    if result["ok"]:
        messages.success(
            request,
            f"{candidate.network} is now one of your verified networks. Sign rules of engagement "
            "for it before anything is tested.",
        )
    else:
        messages.warning(request, f"Not added: {services.failed_condition(result)}")
    return redirect("networks:detail", organization.slug, candidate.pk)
