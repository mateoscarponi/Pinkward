from django.contrib.auth.decorators import login_required
from django.db.models import Count
from django.shortcuts import render
from django.views.decorators.http import require_GET

from .access import org_member_required


@require_GET
@login_required
def organization_list(request):
    memberships = request.user.memberships.select_related("organization").order_by(
        "organization__name"
    )
    return render(request, "orgs/list.html", {"memberships": memberships})


@require_GET
@org_member_required()
def dashboard(request):
    from inventory.models import Asset
    from inventory.views import visible_assets, visible_services
    from remediation.models import Finding
    from remediation.views import visible_findings
    from scopes.models import OwnershipProof

    organization = request.organization
    scopes = organization.scopes.all()
    active = visible_findings(organization).filter(status__in=Finding.ACTIVE_STATUSES)
    by_priority = dict(active.values_list("priority").annotate(n=Count("id")))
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
        "last_import": organization.import_batches.first(),
        "onboarding": _onboarding(organization, scopes),
        # A lapse hides a scope's data and stops collection and tests: say so where people look.
        "scope_alerts": [
            (scope, alert)
            for scope in scopes.prefetch_related("proofs")
            if (alert := scope.verification_alert())
        ],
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
