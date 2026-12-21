"""Two tripwires of the logistics training scenario: one that robots touch, and one that matters."""

from __future__ import annotations

from datetime import timedelta

from django.utils import timezone

from . import tripwires
from .models import Tripwire

# place, kind, who touched it: address, program, days ago
STORY = (
    (
        "/old-admin/backup.zip",
        Tripwire.Kind.PATH,
        (("203.0.113.45", "", 5), ("203.0.113.88", "", 3), ("203.0.113.45", "", 1)),
    ),
    (
        "Accounts folder, file old-keys.txt",
        Tripwire.Kind.KEY,
        (("203.0.113.140", "python-requests/2.32", 1),),
    ),
)


def record_training_tripwires(organization, user=None) -> bool:
    """Once. Returns False if it already ran."""
    home = tripwires.homes(organization).filter(identifier="www.example.com").first()
    if home is None or organization.tripwires.exists():
        return False
    now = timezone.now()
    for place, kind, touches in STORY:
        tripwire = tripwires.add(
            organization, kind=kind, asset=home, place=place, public=False, user=user
        )
        placed = now - timedelta(days=8)
        tripwires.touch(tripwire.token, source="192.0.2.10", program="Our own test", when=placed)
        Tripwire.objects.filter(pk=tripwire.pk).update(placed_at=placed + timedelta(minutes=5))
        for source, program, ago in touches:
            when = now - timedelta(days=ago)
            tripwires.touch(tripwire.token, source=source, program=program, when=when)
    return True
