import logging

from celery import shared_task
from django.core.exceptions import ValidationError

from core.audit import record

from .models import TestRun

logger = logging.getLogger(__name__)


@shared_task(name="validation.execute_run")
def execute_run(run_id: int) -> str:
    from .engine import execute_run as run_tests

    run = TestRun.objects.select_related("scope", "organization").get(pk=run_id)
    return run_tests(run).status


@shared_task(name="validation.check_networks")
def check_networks() -> int:
    """Every hour: the next slice of each verified network whose check is due, inside its window
    (ADR 0011). Each slice is an ordinary test run, with its probe log."""
    from .engine import due_sweeps, start_sweep

    started = 0
    for scope in due_sweeps():
        try:
            run = start_sweep(scope, user=None)
        except ValidationError:
            logger.info("Network check of scope %s could not start", scope.pk)
            continue
        record(
            "testing.sweep_started",
            organization=scope.organization,
            target=run,
            network=scope.value,
            trigger="schedule",
        )
        execute_run.delay(run.pk)
        started += 1
    return started
