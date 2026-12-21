"""The training organization's receipt: an old Telnet service, already closed and tested.

The test answers from a recording, still through the egress guard and its log, and the receipt
says that it is a training example.
"""

from __future__ import annotations

from datetime import UTC, datetime, time, timedelta

from django.utils import timezone

from inventory.importers import Row
from inventory.services import run_import
from remediation.models import Finding
from scopes.models import Scope
from validation import engine

from . import services
from .models import Receipt

ADDRESS, PORT = "192.0.2.60", 23


def record_training_receipt(organization, user=None) -> bool:
    if Receipt.objects.filter(organization=organization).exists():
        return False
    office = organization.scopes.active().filter(kind=Scope.Kind.CIDR, value="192.0.2.0/24").first()
    if office is None or engine.policy_for(office).effective_level() < 1:
        return False
    run_import(
        organization,
        [
            Row(
                ip=ADDRESS,
                port=PORT,
                protocol="telnet",
                product="Telnet of an old switch",
                observed_at=timezone.now() - timedelta(days=2),
            )
        ],
        source="inventory",
        uploaded_by=user,
        filename="old-switch.csv",
    )
    finding = Finding.objects.get(organization=organization, asset__ip=ADDRESS, asset__port=PORT)
    # At the demo's 14:02 UTC, inside the signed hours whenever the data are loaded.
    moment = datetime.combine(timezone.now().date(), time(14, 2), tzinfo=UTC)
    engine.retest(finding, user=user, now=moment)
    services.make(finding, user=user)
    return True
