"""The remediation assistant in the training scenarios (ADR 0013).

Every training organization has the assistant on, with the built-in offline provider: nothing
leaves the computer and no key is needed. The logistics scenario also gets two drafts about its
most urgent findings, one already reviewed and one waiting for a person.
"""

from __future__ import annotations

from remediation.models import Finding

from . import services
from .models import AssistantSettings, Draft, Provider


def enable(organization) -> bool:
    """Turn the assistant on with the offline provider, unless someone already set it."""
    _, created = AssistantSettings.objects.get_or_create(
        organization=organization, defaults={"enabled": True, "provider": Provider.OFFLINE}
    )
    return created


def record_training_drafts(organization, user) -> bool:
    """Two offline drafts, once: the first reviewed by ``user``, the second still a draft."""
    if Draft.objects.filter(organization=organization).exists():
        return False
    enable(organization)
    findings = (
        Finding.objects.filter(
            organization=organization,
            status__in=Finding.ACTIVE_STATUSES,
            asset__kind="service",
        )
        .select_related("asset", "organization")
        .order_by("-priority_rank", "-score", "pk")[:2]
    )
    made = False
    for index, finding in enumerate(findings):
        draft = services.request_draft(finding, user=user)
        made = True
        if index == 0 and draft.status == Draft.Status.DRAFT:
            services.review(draft, decision="reviewed", user=user)
    return made
