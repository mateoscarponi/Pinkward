"""Cloud accounts: the list with the form to connect one, one account with what its last check
read, and what people do with it (ADR 0014)."""

from __future__ import annotations

import json

from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from core import background, ratelimit
from orgs.access import org_member_required
from orgs.models import Membership
from remediation.models import Finding

from . import analysis, files, services, tasks
from .findings import KEYS
from .models import CloudAccount, CloudCheck
from .providers import aws, aws_ai
from .providers.base import Snapshot

ANALYST = Membership.Role.ANALYST
ADMIN = Membership.Role.ADMIN
CHECKS_PER_HOUR = 6
UPLOADS_PER_HOUR = 20
TESTS_PER_HOUR = 10
SHOWN_CHECKS = 8
FILE = CloudAccount.Access.FILE
# Where the provider's program already runs, signed in, in the browser.
SHELLS = {
    CloudAccount.Provider.AZURE: ("Azure Cloud Shell", "https://shell.azure.com/"),
    CloudAccount.Provider.GOOGLE: ("Google Cloud Shell", "https://shell.cloud.google.com/"),
}


def _account(request, account_id) -> CloudAccount:
    return get_object_or_404(CloudAccount, organization=request.organization, pk=account_id)


def _connected(request, account_id) -> CloudAccount:
    """An account the platform connects to, not one read from uploaded lists."""
    accounts = CloudAccount.objects.exclude(access=FILE)
    return get_object_or_404(accounts, organization=request.organization, pk=account_id)


def _limits() -> dict:
    return {
        "buckets": aws.MAX_BUCKETS,
        "items": aws.MAX_ITEMS,
        "session_minutes": aws.SESSION_SECONDS // 60,
        "answer_megabytes": aws.MAX_ANSWER // (1024 * 1024),
        "timeout": int(aws.TIMEOUT),
        "checks_per_hour": CHECKS_PER_HOUR,
    }


def _permissions() -> list[dict]:
    return [{"action": action, "reads": aws.WHAT_IT_READS[action]} for action in aws.READ_ACTIONS]


# --- The list ----------------------------------------------------------------------------------


@require_GET
@org_member_required()
def overview(request):
    return _overview(request)


def _overview(request, form: dict | None = None, status: int = 200):
    organization = request.organization
    accounts = list(CloudAccount.objects.filter(organization=organization))
    running = set(
        CloudCheck.objects.filter(
            account__in=accounts,
            status=CloudCheck.Status.RUNNING,
            started_at__gte=timezone.now() - services.RUN_TIMEOUT,
        ).values_list("account_id", flat=True)
    )
    for account in accounts:
        account.latest = services.latest(account)
        account.is_running = account.pk in running
    options = services.access_options(organization)
    # A training organization reads one recorded account; once it is connected there is no other.
    training_full = organization.is_training and bool(accounts)
    return render(
        request,
        "cloud/overview.html",
        {
            "organization": organization,
            "accounts": accounts,
            "running": any(account.is_running for account in accounts),
            "configured": organization.is_training or aws.configured(),
            "access": [
                {"value": value, "label": label, "why": options[value]}
                for value, label in CloudAccount.Access.choices
                if value in options
            ],
            "regions": aws.known_regions(),
            "form": form or {"access": CloudAccount.Access.ROLE, "regions": []},
            "can_declare": request.membership.has_role(ADMIN) and not organization.is_training,
            "can_connect": request.membership.has_role(ADMIN) and not training_full,
            "training_full": training_full,
            "permissions": _permissions(),
            "limits": _limits(),
        },
        status=status,
    )


@require_POST
@org_member_required(ADMIN)
def connect(request):
    form = {key: request.POST.get(key, "") for key in ("account_id", "label", "access", "role_arn")}
    form["regions"] = request.POST.getlist("regions")
    try:
        account = services.connect(request.organization, **form, user=request.user, request=request)
    except services.CloudError as exc:
        messages.error(request, str(exc))
        return _overview(request, form=form, status=400)
    if account.access == CloudAccount.Access.ROLE:
        messages.success(
            request,
            "Connected. Now create the read-only role in the account with the two policies below, "
            "paste its ARN in the settings, then test the connection.",
        )
    else:
        messages.success(request, "Connected. Test the connection, then check the account.")
    return redirect("cloud:account", request.organization.slug, account.pk)


# --- One account -------------------------------------------------------------------------------


def _read(snapshot: Snapshot | None) -> dict:
    """What the last check read, grouped for the page, with what each item exposes."""
    if snapshot is None:
        return {}
    exposures = {(e.kind, e.identifier): e for e in analysis.exposures(snapshot)}
    attached = {address for machine in snapshot.machines for address in machine.addresses}
    machines = []
    for machine in sorted(snapshot.machines, key=lambda m: (m.region, m.name, m.id)):
        machines.append(
            {
                "machine": machine,
                "groups": [
                    {
                        "id": group,
                        "name": snapshot.group_names.get(f"{machine.region}/{group}", ""),
                        "open": f"{machine.region}/{group}" in snapshot.rules,
                    }
                    for group in machine.groups
                ],
                "addresses": [
                    {"ip": address, "exposure": exposures.get(("ip", address))}
                    for address in machine.addresses
                ],
            }
        )
    return {
        "storage": [
            {
                "bucket": bucket,
                "exposure": exposures.get(("cloud_storage", snapshot.storage_id(bucket))),
            }
            for bucket in snapshot.storage
        ],
        "guardrails": snapshot.storage_guardrails,
        "all_guardrails": aws.GUARDRAILS,
        "machines": machines,
        "spare_addresses": [a for a in snapshot.addresses if a.ip not in attached],
        "balancers": snapshot.balancers,
        "databases": [
            {"database": database, "exposure": exposures.get(("hostname", database.host))}
            for database in snapshot.databases
        ],
        "ai": analysis.ai_overview(snapshot),
        "idle_groups": analysis.idle_groups(snapshot),
        "calls": snapshot.calls,
        "errors": snapshot.errors,
        "truncated": snapshot.truncated,
        "regions": snapshot.regions,
        "identity": snapshot.identity,
    }


@require_GET
@org_member_required()
def account_detail(request, account_id):
    from remediation.views import visible_findings

    account = _account(request, account_id)
    organization = request.organization
    latest = services.latest(account)
    snapshot = Snapshot.from_dict(latest.snapshot) if latest and latest.snapshot else None
    findings = (
        visible_findings(organization)
        .filter(
            fingerprint_id__in=list(KEYS),
            change__cloud_account=account.pk,
            status__in=Finding.ACTIVE_STATUSES,
        )
        .order_by("-priority_rank", "-score", "pk")
    )
    if account.access == FILE:
        return _lists(request, account, latest, snapshot, findings)
    principal = services.platform_principal(organization)
    is_running = services.running(account).exists()
    checks = list(account.checks.select_related("started_by")[:SHOWN_CHECKS])
    options = services.access_options(organization)
    return render(
        request,
        "cloud/account.html",
        {
            "organization": organization,
            "account": account,
            "latest": latest,
            "read": _read(snapshot),
            "findings": findings,
            "checks": checks,
            "stale_after": timezone.now() - services.RUN_TIMEOUT,
            "running": is_running,
            "principal": principal,
            "trust_policy": json.dumps(
                aws.trust_policy(principal or "<the platform's identity>", account.external_id),
                indent=2,
            ),
            "read_policy": json.dumps(aws.read_policy(ai=account.read_ai), indent=2),
            "permissions": _permissions(),
            "ai_permissions": [
                {"action": action, "reads": aws_ai.WHAT_IT_READS[action]}
                for action in aws.AI_ACTIONS
            ],
            "regions": aws.known_regions(),
            "access_unavailable": options.get(account.access, ""),
            "can_check": request.membership.has_role(ANALYST),
            "can_admin": request.membership.has_role(ADMIN),
            "limits": _limits(),
        },
    )


def _lists(request, account, latest, snapshot, findings):
    """An account read from uploaded lists (ADR 0026)."""
    addresses = files.public_addresses(account, snapshot) if snapshot else []
    shell_name, shell_url = SHELLS[account.provider]
    return render(
        request,
        "cloud/lists.html",
        {
            "organization": request.organization,
            "account": account,
            "kind": analysis.WORDS[account.provider]["account"],
            "latest": latest,
            "snapshot": snapshot,
            "findings": findings,
            "addresses": addresses,
            "unlisted": sum(not row.listed for row in addresses),
            "idle_groups": analysis.idle_groups(snapshot) if snapshot else [],
            "lists": files.lists_for(account),
            "shell_name": shell_name,
            "shell_url": shell_url,
            "max_megabytes": files.MAX_BYTES // (1024 * 1024),
            "can_check": request.membership.has_role(ANALYST),
            "can_admin": request.membership.has_role(ADMIN),
        },
    )


@require_POST
@org_member_required(ADMIN)
def declare(request):
    try:
        account = files.declare(
            request.organization,
            provider=request.POST.get("provider", ""),
            account_id=request.POST.get("account_id", ""),
            label=request.POST.get("label", ""),
            is_ours=request.POST.get("is_ours") == "on",
            user=request.user,
            request=request,
        )
    except services.CloudError as exc:
        messages.error(request, str(exc))
        return redirect("cloud:overview", request.organization.slug)
    messages.success(request, "Added. Now run the commands below and upload the lists.")
    return redirect("cloud:account", request.organization.slug, account.pk)


@require_POST
@org_member_required(ANALYST)
def upload(request, account_id):
    accounts = CloudAccount.objects.filter(organization=request.organization, access=FILE)
    account = get_object_or_404(accounts, pk=account_id)
    if not ratelimit.hit(f"cloud-upload:{account.pk}", limit=UPLOADS_PER_HOUR, window_seconds=3600):
        messages.error(request, "Too many uploads for this account this hour. Try again later.")
        return redirect("cloud:account", request.organization.slug, account.pk)
    # Never more than one byte past the limit is read: a larger file is refused by the reader.
    uploads = {
        item["id"]: request.FILES[item["id"]].read(files.MAX_BYTES + 1)
        for item in files.lists_for(account)
        if item["id"] in request.FILES
    }
    try:
        check, refused = files.read_lists(account, uploads, user=request.user, request=request)
    except services.CloudError as exc:
        messages.error(request, str(exc))
    else:
        messages.success(
            request,
            f"Read. Problems opened: {check.findings_opened}. Closed: {check.findings_resolved}. "
            "The files were not kept.",
        )
        if refused:
            messages.warning(
                request,
                f"{refused} entries were left out, because they do not say that they belong to "
                f"{account.account_id}. Nothing was closed.",
            )
    return redirect("cloud:account", request.organization.slug, account.pk)


@require_POST
@org_member_required(ANALYST)
def check_now(request, account_id):
    account = _connected(request, account_id)
    slug = request.organization.slug
    if not account.enabled:
        messages.error(request, "This account is turned off. An administrator can turn it on.")
        return redirect("cloud:account", slug, account.pk)
    if not ratelimit.hit(f"cloud-check:{account.pk}", limit=CHECKS_PER_HOUR, window_seconds=3600):
        messages.error(
            request, "Too many checks of this account this hour. The daily check runs too."
        )
        return redirect("cloud:account", slug, account.pk)
    try:
        check = services.start_check(
            account, trigger=CloudCheck.Trigger.MANUAL, user=request.user, request=request
        )
    except services.CloudError as exc:
        messages.info(request, str(exc))
        return redirect("cloud:account", slug, account.pk)
    background.start(tasks.check_account, check.pk)
    messages.success(
        request, "Check started: reading the account. Results appear here when it ends."
    )
    return redirect("cloud:account", slug, account.pk)


@require_POST
@org_member_required(ADMIN)
def test(request, account_id):
    account = _connected(request, account_id)
    slug = request.organization.slug
    if not ratelimit.hit(f"cloud-test:{account.pk}", limit=TESTS_PER_HOUR, window_seconds=3600):
        messages.error(request, "Too many tests of this account this hour. Try again later.")
        return redirect("cloud:account", slug, account.pk)
    try:
        services.verify_connection(account, user=request.user, request=request)
    except services.CloudError as exc:
        messages.error(request, f"The test failed: {exc}")
    else:
        messages.success(request, f"The connection works. AWS answered as {account.identity}.")
    return redirect("cloud:account", slug, account.pk)


@require_POST
@org_member_required(ADMIN)
def update(request, account_id):
    account = _connected(request, account_id)
    try:
        services.update(
            account,
            label=request.POST.get("label", ""),
            regions=request.POST.getlist("regions"),
            enabled=request.POST.get("enabled") == "on",
            read_ai=request.POST.get("read_ai") == "on",
            role_arn=request.POST.get("role_arn") if "role_arn" in request.POST else None,
            user=request.user,
            request=request,
        )
    except services.CloudError as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, "Saved.")
    return redirect("cloud:account", request.organization.slug, account.pk)


@require_POST
@org_member_required(ADMIN)
def remove(request, account_id):
    account = _account(request, account_id)
    name = str(account)
    services.remove(account, user=request.user, request=request)
    messages.success(
        request,
        f"{name} was removed. What it reported is no longer shown; the activity record keeps "
        "what happened.",
    )
    return redirect("cloud:overview", request.organization.slug)
