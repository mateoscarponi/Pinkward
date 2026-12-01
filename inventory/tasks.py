"""Background discovery: the first run after a domain is verified, and a weekly refresh."""

from celery import shared_task

from scopes.models import Scope


@shared_task(name="inventory.discover_scope")
def discover_scope(scope_id: int, only_if_new: bool = False, run_id: int | None = None) -> str:
    from .discovery import DiscoveryError, run_discovery
    from .models import DiscoveryRun

    scope = Scope.objects.filter(pk=scope_id).select_related("organization").first()
    if scope is None:
        return "missing"
    if only_if_new and scope.discovery_runs.exists():
        return "already discovered"
    # A run started from the page already exists, so the page can show it while it works.
    run = DiscoveryRun.objects.filter(pk=run_id, scope=scope).first() if run_id else None
    try:
        run = run_discovery(scope, user=run.started_by if run else None, run=run)
    except DiscoveryError:
        return "skipped"
    return f"{run.hostnames_found} host names, {run.addresses_found} addresses"


@shared_task(name="inventory.refresh_attack_surface")
def refresh_attack_surface() -> int:
    """Re-run discovery for every verified domain, so new host names and aliases show up."""
    count = 0
    for scope in Scope.objects.active().filter(kind=Scope.Kind.DOMAIN):
        discover_scope.delay(scope.pk)
        count += 1
    return count
