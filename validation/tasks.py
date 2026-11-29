from celery import shared_task

from .models import TestRun


@shared_task(name="validation.execute_run")
def execute_run(run_id: int) -> str:
    from .engine import execute_run as run_tests

    run = TestRun.objects.select_related("scope", "organization").get(pk=run_id)
    return run_tests(run).status
