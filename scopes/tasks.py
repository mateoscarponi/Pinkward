from celery import shared_task

from .verification import refresh_due_proofs


@shared_task(name="scopes.refresh_ownership_proofs")
def refresh_ownership_proofs() -> dict[str, int]:
    """Re-check proofs that are about to expire and expire the ones that lapsed."""
    return refresh_due_proofs()
