from celery import shared_task

from .services import purge_old_events


@shared_task(name="intel.purge_old_decoy_events")
def purge_old_decoy_events() -> int:
    """Data minimisation: remove decoy events older than the retention period."""
    return purge_old_events()
