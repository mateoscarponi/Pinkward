"""The tickets card on a finding's page (ADR 0015)."""

from django import template

from orgs.models import Membership
from remediation.models import Finding

from .. import services

register = template.Library()


@register.inclusion_tag("integrations/_card.html", takes_context=True)
def ticket_card(context, finding):
    request = context["request"]
    rows = services.for_finding(finding)
    for row in rows:
        row["below"] = finding.priority_rank < row["integration"].min_rank
    return {
        "organization": request.organization,
        "finding": finding,
        "rows": rows,
        "can_send": request.membership.has_role(Membership.Role.ANALYST)
        and finding.status in Finding.ACTIVE_STATUSES,
        "can_admin": request.membership.has_role(Membership.Role.ADMIN),
        "csrf_token": context.get("csrf_token"),
    }
