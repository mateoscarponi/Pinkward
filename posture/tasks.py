from celery import shared_task

from . import services


@shared_task(name="posture.run_scheduled_checks")
def run_scheduled_checks() -> dict[str, int]:
    """Run posture checks daily, so the score and certificate warnings never go stale."""
    return services.run_all()
