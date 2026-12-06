"""What people do with integrations, and where the platform may send (ADR 0015)."""

from __future__ import annotations

import base64
import re
import secrets as system_random

from django.conf import settings
from django.utils import timezone

from core import netsafe
from core.audit import record
from remediation.models import Finding
from scopes.models import Scope

from . import kinds, sync, transport
from . import secrets as env
from .models import Delivery, Integration

GITHUB_HOST = "api.github.com"
SLACK_HOST = "hooks.slack.com"
JIRA_SUFFIX = ".atlassian.net"
# Teams workflows answer at Power Automate hosts such as default1a2b.12.environment.api.
# powerplatform.com; those on logic.azure.com moved there from November 30, 2025, and Azure Logic
# Apps keep it (R14.5). An operator can add others (INTEGRATION_WEBHOOK_HOSTS).
TEAMS_SUFFIXES = (".environment.api.powerplatform.com", ".logic.azure.com")

_REPOSITORY = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}")
_SITE_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_PROJECT = re.compile(r"[A-Z][A-Z0-9_]{0,19}")
_ISSUE_TYPE = re.compile(r"[\w .()-]{1,60}")


class IntegrationError(Exception):
    pass


def _extra_hosts() -> set[str]:
    return {host.lower().rstrip(".") for host in settings.INTEGRATION_WEBHOOK_HOSTS}


def _host(url: str) -> str | None:
    try:
        host, _ = netsafe.split_https_url(url)
    except netsafe.UnsafeDestinationError:
        return None
    return host


def verified_domain(organization, host: str) -> bool:
    """Whether ``host`` is inside a domain the organization verified (ADR 0001)."""
    return any(
        scope.is_active and scope.contains_hostname(host)
        for scope in Scope.objects.filter(organization=organization, kind=Scope.Kind.DOMAIN)
    )


def webhook_host_allowed(organization, host: str) -> bool:
    return host in _extra_hosts() or verified_domain(organization, host)


def destination(integration) -> tuple[str | None, str]:
    """The host ``integration`` sends to, and what is wrong when there is none."""
    if integration.kind == Integration.Kind.GITHUB:
        return GITHUB_HOST, ""
    if integration.kind == Integration.Kind.JIRA:
        return integration.site, ""
    if integration.kind == Integration.Kind.WEBHOOK:
        host = _host(integration.url)
        if host is None:
            return None, "The webhook's address is not an https:// address with a host name."
        if not webhook_host_allowed(integration.organization, host):
            return None, (
                f"{host} is not inside a domain this organization verified. Verify it first, or "
                "ask your operator to list it in INTEGRATION_WEBHOOK_HOSTS."
            )
        return host, ""
    variable = env.name(integration, env.URL)
    url = env.read(integration, env.URL)
    if not url:
        return None, ""
    host = _host(url)
    if integration.kind == Integration.Kind.SLACK:
        if host != SLACK_HOST:
            return None, f"{variable} is not a Slack incoming webhook address ({SLACK_HOST})."
        return host, ""
    if host is None or not (host.endswith(TEAMS_SUFFIXES) or host in _extra_hosts()):
        return None, (
            f"{variable} is not the address of a Teams workflow (a host ending in "
            f"{TEAMS_SUFFIXES[0].lstrip('.')})."
        )
    return host, ""


def problems(integration) -> list[str]:
    """Why ``integration`` cannot send now, in plain words."""
    found = []
    if integration.organization.is_training:
        return found
    missing = env.missing(integration)
    if missing:
        found.append("Missing in the environment: " + ", ".join(missing) + ".")
    _, wrong = destination(integration)
    if wrong:
        found.append(wrong)
    return found


def allowed_hosts() -> set[str]:
    """Every host an integration may reach now: enabled, configured and allowed (section 3)."""
    hosts = set()
    for integration in Integration.objects.filter(
        enabled=True, organization__is_training=False
    ).select_related("organization"):
        if env.configured(integration):
            host, _ = destination(integration)
            if host:
                hosts.add(host)
    return hosts


def suggested_secret() -> str:
    """A fresh signing secret in Standard Webhooks' format, shown once and never stored."""
    return "whsec_" + base64.b64encode(system_random.token_bytes(32)).decode("ascii")


# --- Creating and changing ----------------------------------------------------------------------


def _clean(organization, kind: str, data: dict) -> dict:
    if kind not in Integration.Kind.values:
        raise IntegrationError("Choose where the findings go.")
    name = " ".join(str(data.get("name", "")).split())[:80]
    if not name:
        raise IntegrationError("Give it a name, such as the repository or the channel.")
    min_priority = data.get("min_priority") or Finding.Priority.URGENT
    if min_priority not in Finding.Priority.values:
        raise IntegrationError("Choose the lowest priority to send.")
    detail = data.get("detail") or (
        Integration.Detail.BRIEF if kind in ("slack", "teams") else Integration.Detail.FULL
    )
    if detail not in Integration.Detail.values:
        raise IntegrationError("Choose how much each ticket says.")
    clean = {"name": name, "min_priority": min_priority, "detail": detail}
    if kind == Integration.Kind.GITHUB:
        repository = str(data.get("repository", "")).strip().strip("/")
        if repository.startswith("https://github.com/"):
            repository = repository.removeprefix("https://github.com/").strip("/")
        if not _REPOSITORY.fullmatch(repository) or repository.endswith(".git"):
            raise IntegrationError(
                "Write the repository as owner/name, for example acme/infrastructure."
            )
        clean["repository"] = repository
    elif kind == Integration.Kind.JIRA:
        site = str(data.get("site", "")).strip().lower().removeprefix("https://").strip("/")
        label = site.removesuffix(JIRA_SUFFIX)
        if not site.endswith(JIRA_SUFFIX) or not _SITE_LABEL.fullmatch(label):
            raise IntegrationError("Write your Jira Cloud site, for example acme.atlassian.net.")
        project = str(data.get("project", "")).strip().upper()
        if not _PROJECT.fullmatch(project):
            raise IntegrationError(
                "Write the project key, the capital letters before an issue number."
            )
        issue_type = " ".join(str(data.get("issue_type", "")).split()) or "Task"
        if not _ISSUE_TYPE.fullmatch(issue_type):
            raise IntegrationError("Write the issue type as Jira names it, such as Task or Bug.")
        clean.update({"site": site, "project": project, "issue_type": issue_type})
    elif kind == Integration.Kind.WEBHOOK:
        url = str(data.get("url", "")).strip()
        host = _host(url)
        if host is None:
            raise IntegrationError(
                "The webhook needs an https:// address with a host name, on port 443."
            )
        if not webhook_host_allowed(organization, host):
            raise IntegrationError(
                f"{host} is not inside a domain this organization verified. Verify the domain "
                "first, or ask your operator to list the host in INTEGRATION_WEBHOOK_HOSTS."
            )
        clean["url"] = url[:500]
    return clean


def create(organization, *, kind: str, data: dict, user, request=None) -> Integration:
    clean = _clean(organization, kind, data)
    integration = Integration.objects.create(
        organization=organization, kind=kind, created_by=user, **clean
    )
    record(
        "integration.created",
        request=request,
        organization=organization,
        target=integration,
        kind=kind,
        where=integration.where[:200],
        min_priority=integration.min_priority,
        detail=integration.detail,
    )
    return integration


def update(integration, *, data: dict, enabled: bool, user, request=None) -> Integration:
    clean = _clean(integration.organization, integration.kind, data)
    for field, value in clean.items():
        setattr(integration, field, value)
    integration.enabled = enabled
    integration.save()
    record(
        "integration.updated",
        request=request,
        organization=integration.organization,
        target=integration,
        enabled=enabled,
        min_priority=integration.min_priority,
        detail=integration.detail,
    )
    return integration


def remove(integration, *, user, request=None) -> None:
    """Forget the integration and its links. Nothing is deleted in the tracker."""
    organization = integration.organization
    record(
        "integration.removed",
        request=request,
        organization=organization,
        target=integration,
        kind=integration.kind,
        tickets=integration.links.count(),
    )
    integration.delete()


def check_connection(integration, *, user, request=None) -> str:
    """Ask the tracker or channel whether the integration works. Raises IntegrationError."""
    found = problems(integration)
    if found:
        raise IntegrationError(" ".join(found))
    kind = kinds.of(integration)
    if integration.is_waiting:
        until = timezone.localtime(integration.waiting_until)
        raise IntegrationError(
            f"{kind.service} asked the platform to slow down. Test it again after {until:%H:%M %Z}."
        )
    try:
        said = kind.test(integration)
    except (transport.Retry, transport.Refused) as exc:
        integration.last_error = str(exc)
        integration.save(update_fields=["last_error"])
        record(
            "integration.tested",
            request=request,
            organization=integration.organization,
            target=integration,
            result="failed",
        )
        raise IntegrationError(str(exc)) from None
    integration.verified_at = timezone.now()
    integration.last_error = ""
    integration.save(update_fields=["verified_at", "last_error"])
    record(
        "integration.tested",
        request=request,
        organization=integration.organization,
        target=integration,
        result="passed",
    )
    return said


def resume(integration, *, user, request=None) -> int:
    """After a person fixed what paused it: send again what failed. Returns how many."""
    now = timezone.now()
    integration.paused_reason = ""
    integration.last_error = ""
    integration.save(update_fields=["paused_reason", "last_error"])
    again = integration.deliveries.filter(status=Delivery.Status.FAILED).update(
        status=Delivery.Status.PENDING, attempts=0, next_attempt_at=now, last_error=""
    )
    record(
        "integration.resumed",
        request=request,
        organization=integration.organization,
        target=integration,
        again=again,
    )
    return again


def send_finding(integration, finding, *, user, request=None):
    """Send one finding by hand, whatever its priority. Returns its link."""
    if finding.organization_id != integration.organization_id:
        raise IntegrationError("That finding belongs to another organization.")
    if finding.status not in Finding.ACTIVE_STATUSES:
        raise IntegrationError("Only open findings are sent.")
    if not integration.enabled:
        raise IntegrationError(f"{integration.name} is turned off.")
    link = sync.open_ticket(integration, finding)
    if link is None:
        raise IntegrationError(f"It is already in {integration.name}.")
    record(
        "integration.finding_sent",
        request=request,
        organization=integration.organization,
        target=finding,
        integration=integration.pk,
    )
    return link


def for_finding(finding) -> list[dict]:
    """Each integration of the finding's organization, with the finding's ticket in it if any."""
    links = {link.integration_id: link for link in finding.ticket_links.all()}
    rows = []
    for integration in Integration.objects.filter(organization=finding.organization_id):
        rows.append({"integration": integration, "link": links.get(integration.pk)})
    return rows
