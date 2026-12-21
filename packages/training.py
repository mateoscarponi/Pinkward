"""Two dependency files for the logistics training scenario, read by the real code and compared
with a recorded piece of the public lists, so that nothing is fetched for training data."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import date, timedelta

from django.utils import timezone

from .models import PackageFile

PRICES = b"""--extra-index-url https://packages.example.com/simple
django==5.2.9
djangoo==1.0
requests[socks]>=2.32
example-tariff-sync==4.1
"""
TRACKING = b"""{"name": "tracking", "dependencies": {
  "react": "^19.0.0", "lodash": "^4.17.21", "lodahs": "^1.0.0", "@example/ui": "^2.0.0",
  "freight-label-kit": "^0.1.0", "shipment-eta-tools": "^1.2.0"}}
"""
POPULAR = ("requests", "django", "react", "lodash")
NOT_PUBLIC = {"example-tariff-sync", "@example/ui", "shipment-eta-tools"}
APPEARED = {"freight-label-kit": timedelta(days=6)}


def look_up(names: Iterable[str]) -> dict[str, date | bool]:
    """What ``lists.look_up`` would answer, from the recording."""
    today = timezone.localdate()
    return {
        name: today - APPEARED[name] if name in APPEARED else name not in NOT_PUBLIC
        for name in names
    }


def record_training_packages(organization, user) -> bool:
    """Once. Returns False if it already ran."""
    from . import services

    if PackageFile.objects.filter(organization=organization).exists():
        return False
    for project, kind, data in (
        ("Price calculator", PackageFile.Kind.REQUIREMENTS, PRICES),
        ("Tracking page", PackageFile.Kind.PACKAGE_JSON, TRACKING),
    ):
        file = services.add_file(
            organization, project=project, kind=kind, data=data, own_index=False, user=user
        )
    services.choose(organization, file.names.get(name="lodahs"), user=user)
    return True
