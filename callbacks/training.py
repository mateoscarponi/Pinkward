"""The logistics training scenario: its procedure, a few drills that get better, and one open."""

from __future__ import annotations

from datetime import timedelta

from django.utils import timezone

from .models import CallbackDrill, Procedure

Area = CallbackDrill.Area
# area, scene, days ago, minutes until the check was made (None: it was not made)
DRILLS = (
    (Area.MONEY, "boss-in-a-hurry", 200, None),
    (Area.IT, "lost-phone", 195, None),
    (Area.MONEY, "new-account", 100, 25),
    (Area.CUSTOMERS, "let-me-see", 98, None),
    (Area.IT, "read-me-the-code", 12, 6),
    (Area.MONEY, "boss-in-a-hurry", 10, 9),
)


def record_training_callbacks(organization, user=None) -> bool:
    """Once. Returns False if it already ran."""
    if Procedure.objects.filter(organization=organization).exists():
        return False
    Procedure.objects.create(
        organization=organization,
        known_numbers="The supplier list in the accounts program",
        second_person="The operations manager",
        amount="$1,000",
        waiting_hours=24,
        helpers="Only our IT company, and only after we call them",
        tell="The IT lead",
        written_by=user,
    )
    now = timezone.now()
    for area, scene, ago, minutes in DRILLS:
        started = now - timedelta(days=ago)
        CallbackDrill.objects.create(
            organization=organization,
            area=area,
            scene_id=scene,
            word="",
            started_at=started,
            done_at=started + timedelta(minutes=minutes or 5),
            result="not-checked" if minutes is None else "checked",
            minutes=minutes,
        )
    CallbackDrill.objects.create(
        organization=organization, area=Area.PEOPLE, scene_id="new-account", started_at=now
    )
    return True
