"""The reports of the training organization: one waiting too long and one that was real."""

from __future__ import annotations

from datetime import timedelta

from django.utils import timezone

from remediation.models import Finding

from .models import ReportingPolicy, ResearchReport


def record_training_disclosure(organization, user=None) -> bool:
    if ReportingPolicy.objects.filter(organization=organization).exists():
        return False
    ReportingPolicy.objects.create(organization=organization, contact="security@example.com")
    today = timezone.localdate()
    git = (
        Finding.objects.filter(organization=organization, asset__ip="198.51.100.7")
        .select_related("asset")
        .first()
    )
    ResearchReport.objects.create(
        organization=organization,
        received_on=today - timedelta(days=6),
        summary="The shop's source code can be downloaded",
        details="Opening /.git/config on the shop shows a file instead of an error page.",
        asset=git.asset if git else None,
        finding=git,
        state=ResearchReport.State.CONFIRMED,
        answered_on=today - timedelta(days=5),
        created_by=user,
    )
    ResearchReport.objects.create(
        organization=organization,
        received_on=today - timedelta(days=8),
        summary="Your site has a critical flaw, pay first and I will say which",
        details="No address, no steps. It asks for money before saying anything.",
        created_by=user,
    )
    return True
