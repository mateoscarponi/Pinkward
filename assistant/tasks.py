"""The background part of a draft written by a model (ADR 0013)."""

from celery import shared_task

from . import providers, services

TIME_LIMIT = int(providers.TIMEOUT) + 60


@shared_task(name="assistant.write_draft", time_limit=TIME_LIMIT, soft_time_limit=TIME_LIMIT - 30)
def write_draft(draft_id: int) -> str:
    draft = services.write(draft_id)
    return draft.status if draft is not None else "missing"
