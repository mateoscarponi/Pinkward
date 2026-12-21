from django.contrib.auth.decorators import login_required
from django.db.models import Count
from django.shortcuts import render
from django.views.decorators.http import require_GET

from accounts import second_step

from .access import org_member_required
from .models import Membership


@require_GET
@login_required
def organization_list(request):
    from consulting.services import active_grants, consultant_for
    from remediation.models import Finding
    from remediation.views import visible_findings

    memberships = list(
        request.user.memberships.select_related("organization").order_by("organization__name")
    )
    for membership in memberships:
        organization = membership.organization
        membership.blocked = second_step.is_blocked(request.user, organization)
        if membership.blocked:
            continue  # not even a number until they set it up
        membership.open_findings = (
            visible_findings(organization).filter(status__in=Finding.ACTIVE_STATUSES).count()
        )
        membership.verified_scopes = organization.scopes.active().count()
    # Organizations a grant lets this person advise (ADR 0019), apart from their own.
    member_of = {membership.organization_id for membership in memberships}
    grants = [g for g in active_grants(request.user) if g.organization_id not in member_of]
    for grant in grants:
        grant.blocked = second_step.is_blocked(request.user, grant.organization)
        if grant.blocked:
            continue
        grant.open_findings = (
            visible_findings(grant.organization).filter(status__in=Finding.ACTIVE_STATUSES).count()
        )
    return render(
        request,
        "orgs/list.html",
        {
            "memberships": memberships,
            "grants": grants,
            "is_consultant": consultant_for(request.user) is not None,
            "has_training": any(m.organization.is_training for m in memberships)
            or any(g.organization.is_training for g in grants),
        },
    )


@require_GET
@org_member_required()
def dashboard(request):

    from inventory.models import Asset, DiscoveryRun
    from inventory.views import visible_assets, visible_services
    from monitoring.views import context_for as monitoring_context
    from remediation import kev_alerts
    from remediation.models import Finding
    from remediation.services import ranked
    from remediation.views import deadline_counts, visible_findings
    from reports import services as reports
    from scopes.models import OwnershipProof
    from validation.models import TestingControl, TestRun

    organization = request.organization
    scopes = organization.scopes.all()
    active = visible_findings(organization).filter(status__in=Finding.ACTIVE_STATUSES)
    by_priority = dict(active.values_list("priority").annotate(n=Count("id")))
    control = TestingControl.objects.filter(organization=organization).first()
    context = {
        "organization": organization,
        "membership": request.membership,
        "scope_count": scopes.count(),
        "active_scope_count": scopes.active().count(),
        "pending_proof_count": OwnershipProof.objects.filter(
            scope__organization=organization, status=OwnershipProof.Status.PENDING
        ).count(),
        "asset_count": visible_services(organization).count(),
        "surface_count": visible_assets(organization).exclude(kind=Asset.Kind.SERVICE).count(),
        "candidate_count": Asset.objects.filter(
            organization=organization, status=Asset.Status.CANDIDATE
        ).count(),
        "priorities": [
            (value, label, by_priority.get(value, 0)) for value, label in Finding.Priority.choices
        ],
        "open_count": sum(by_priority.values()),
        "deadlines": deadline_counts(organization),
        "last_import": organization.import_batches.first(),
        "last_discovery": DiscoveryRun.objects.filter(
            organization=organization, finished_at__isnull=False
        ).first(),
        "top_findings": ranked(active)[:5],
        "score": reports.score(organization),
        "testing_stopped": bool(control and control.stopped),
        "last_run": TestRun.objects.filter(organization=organization)
        .select_related("scope")
        .first(),
        "onboarding": _onboarding(organization, scopes),
        "second_step_due": second_step.due_for(request.user, organization),
        "kev_alerts": kev_alerts.current(organization),
        "can_analyse": request.membership.has_role(Membership.Role.ANALYST),
        # A lapse hides a scope's data and stops collection and tests: say so where people look.
        "scope_alerts": [
            (scope, alert)
            for scope in scopes.prefetch_related("proofs")
            if (alert := scope.verification_alert())
        ],
        # "What changed since {date}": last week's photo of the surface against the latest.
        **monitoring_context(request),
    }
    return render(request, "orgs/dashboard.html", context)


def _onboarding(organization, scopes):
    """The three steps to a first view of the attack surface, or None once they are done."""
    from inventory.models import DiscoveryRun
    from scopes.models import Scope

    domains = scopes.filter(kind=Scope.Kind.DOMAIN)
    verified = domains.active()
    discovered = DiscoveryRun.objects.filter(organization=organization, finished_at__isnull=False)
    steps = {
        "added": domains.exists(),
        "verified": verified.exists(),
        "discovered": discovered.exists(),
    }
    if all(steps.values()):
        return None
    pending = domains.exclude(pk__in=verified.values("pk")).first()
    return {**steps, "pending_scope": pending}
