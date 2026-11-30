"""Start long jobs without making the person wait for them.

With a broker, jobs go to the Celery worker. Without one (local development), Celery would run a
task inside the request, and a test run that paces its probes would hold the page for minutes.
There, the job runs in a thread of the web process instead, with its own database connection.
"""

from __future__ import annotations

import logging
import threading

from django.conf import settings
from django.db import connection

logger = logging.getLogger(__name__)


def start(task, *args) -> None:
    if not settings.TASKS_IN_THREADS:
        task.delay(*args)
        return

    def run() -> None:
        try:
            task(*args)
        except Exception:
            logger.exception("Background task %s failed", task.name)
        finally:
            connection.close()

    threading.Thread(target=run, name=f"task:{task.name}", daemon=True).start()
