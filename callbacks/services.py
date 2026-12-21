"""Write the procedure, run a drill by hand and see if it gets better (research R51)."""

from __future__ import annotations

import statistics

from django.core.exceptions import ValidationError
from django.utils import timezone

from core.audit import record

from .models import CallbackDrill, Procedure
from .scenes import BY_ID, SCENES

MOST_OPEN = 10
QUARTERS = 6


def procedure_of(organization) -> Procedure | None:
    return Procedure.objects.filter(organization=organization).first()


def start(organization, *, area: str, scene_id: str, user, request=None) -> CallbackDrill:
    if area not in CallbackDrill.Area.values or scene_id not in BY_ID:
        raise ValidationError("Choose the area and the scene.")
    if organization.callback_drills.filter(done_at=None).count() >= MOST_OPEN:
        raise ValidationError(f"There are {MOST_OPEN} drills without a result. Finish those first.")
    drill = CallbackDrill.objects.create(
        organization=organization, area=area, scene_id=scene_id, started_at=timezone.now()
    )
    _record("started", drill, user, request)
    return drill


def finish(drill: CallbackDrill, *, result: str, minutes: int | None, user, request=None) -> None:
    if result == CallbackDrill.Result.CHECKED and minutes is None:
        raise ValidationError("Write how many minutes the check took.")
    drill.result, drill.done_at, drill.word = result, timezone.now(), ""
    drill.minutes = minutes if result == CallbackDrill.Result.CHECKED else None
    drill.save()
    _record("finished", drill, user, request)


def cancel(drill: CallbackDrill, *, user, request=None) -> None:
    """Only for one without a result: a bad result stays, because it is what helps to improve."""
    _record("cancelled", drill, user, request)
    drill.delete()


def _record(what: str, drill: CallbackDrill, user, request) -> None:
    record(
        f"callbacks.drill_{what}",
        request=request,
        actor=user,
        organization=drill.organization,
        target=drill,
        area=drill.area,
        scene=drill.scene_id,
    )


def next_scene(organization) -> str:
    """The scene tried the longest ago, or never."""
    last = {}
    for scene_id, started in organization.callback_drills.values_list("scene_id", "started_at"):
        last[scene_id] = max(started, last.get(scene_id, started))
    return min(SCENES, key=lambda s: last[s.id].timestamp() if s.id in last else 0).id


def _row(label: str, drills: list[CallbackDrill]) -> dict:
    minutes = [drill.minutes for drill in drills if drill.minutes is not None]
    return {
        "label": label,
        "drills": len(drills),
        "checked": sum(drill.result == CallbackDrill.Result.CHECKED for drill in drills),
        "minutes": round(statistics.median(minutes)) if minutes else None,
    }


def results(organization) -> dict:
    """Counts only: by area, and by quarter to see the way they go."""
    done = list(organization.callback_drills.exclude(done_at=None).order_by("-started_at"))
    areas: dict[str, list] = {}
    quarters: dict[str, list] = {}
    for drill in done:
        areas.setdefault(drill.get_area_display(), []).append(drill)
        day = drill.started_at
        quarters.setdefault(f"{day.year}, quarter {(day.month + 2) // 3}", []).append(drill)
    return {
        "all": _row("All", done),
        "areas": [_row(label, areas[label]) for label in sorted(areas)],
        "quarters": [_row(label, quarters[label]) for label in list(quarters)[:QUARTERS]],
    }
