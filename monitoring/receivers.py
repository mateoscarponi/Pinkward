"""Take a photo of the surface whenever discovery or the posture checks finish."""

from django.dispatch import receiver

from inventory.signals import discovery_finished
from posture.signals import checks_finished

from . import services


@receiver(discovery_finished)
def photo_after_discovery(sender, run, found, **kwargs):
    services.record_discovery(run, found)


@receiver(checks_finished)
def photo_after_posture(sender, organization, results, checked_at, **kwargs):
    services.record_posture(organization, results, taken_at=checked_at)
