"""Settings, drafts and reviews of the remediation assistant (ADR 0013)."""

from __future__ import annotations

import logging
from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from core.audit import record as audit

from . import checks, context, providers, redaction
from .models import AssistantSettings, Draft, Provider

logger = logging.getLogger(__name__)
# A draft still being written after this long was interrupted (a worker that stopped).
INTERRUPTED_AFTER = timedelta(minutes=15)


class AssistantError(Exception):
    """A person's request that cannot be done, in words for them."""


# --- Settings --------------------------------------------------------------------------------


def settings_for(organization) -> AssistantSettings:
    found = AssistantSettings.objects.filter(organization=organization).first()
    return found or AssistantSettings(organization=organization)


def update_settings(
    organization,
    *,
    enabled: bool,
    provider: str,
    confirm_external: bool = False,
    user=None,
    request=None,
) -> AssistantSettings:
    if provider not in Provider.values:
        raise AssistantError("Choose one of the providers.")
    state = providers.availability()[provider]
    current = settings_for(organization)
    if enabled and (not current.enabled or provider != current.provider):
        if not state.available:
            raise AssistantError(f"{Provider(provider).label} is not available. {state.detail}")
        if state.external and not confirm_external:
            raise AssistantError(
                "Confirm that redacted findings may be sent to the hosted provider."
            )
    before = {"enabled": current.enabled, "provider": current.provider}
    current.enabled = enabled
    current.provider = provider
    current.updated_by = user
    current.save()
    audit(
        "assistant.settings_changed",
        request=request,
        actor=user,
        organization=organization,
        target=current,
        before=before,
        after={"enabled": enabled, "provider": provider},
        destination=state.destination if enabled and state.external else "",
    )
    return current


# --- Drafts ----------------------------------------------------------------------------------


def latest(finding) -> Draft | None:
    return finding.assistant_drafts.exclude(status=Draft.Status.DISCARDED).first()


def expire_interrupted(now=None) -> int:
    now = now or timezone.now()
    return Draft.objects.filter(
        status=Draft.Status.PENDING, requested_at__lt=now - INTERRUPTED_AFTER
    ).update(
        status=Draft.Status.FAILED,
        finished_at=now,
        error="Interrupted before an answer arrived.",
    )


def used_this_hour(organization, now=None) -> int:
    now = now or timezone.now()
    return (
        Draft.objects.filter(organization=organization, requested_at__gte=now - timedelta(hours=1))
        .exclude(provider=Provider.OFFLINE)
        .count()
    )


def request_draft(finding, *, user=None, request=None, now=None) -> Draft:
    """Start a draft about ``finding`` with the organization's provider.

    The offline provider writes it at once; a model writes it in the background. Either way the
    sources, the redaction and the audit event are prepared here, before anything leaves.
    """
    from core import background

    from . import tasks

    organization = finding.organization
    now = now or timezone.now()
    current = settings_for(organization)
    if not current.enabled:
        raise AssistantError("The assistant is off for this organization.")
    expire_interrupted(now)
    if finding.assistant_drafts.filter(status=Draft.Status.PENDING).exists():
        raise AssistantError("A draft about this finding is already being written.")
    provider = current.provider
    state = providers.availability()[provider]
    if not state.available:
        raise AssistantError(f"{Provider(provider).label} is not available. {state.detail}")
    if provider != Provider.OFFLINE and used_this_hour(organization, now) >= (
        settings.ASSISTANT_DRAFTS_PER_HOUR
    ):
        raise AssistantError(
            f"The assistant wrote {settings.ASSISTANT_DRAFTS_PER_HOUR} drafts with a model in the "
            "last hour, the most allowed. Try again later, or use the built-in provider."
        )
    built = context.build(finding)
    draft = Draft(
        organization=organization,
        finding=finding,
        provider=provider,
        model=state.model,
        requested_by=user,
        requested_at=now,
        basis=built.basis,
        sources=[source.as_dict() for source in built.sources],
        references=built.references,
    )
    if provider != Provider.OFFLINE:
        redactor = redaction.for_finding(finding)
        title = redactor.redact(built.title)
        seen = [
            context.Source(s.id, s.kind, s.title, s.location, redactor.redact(s.text))
            for s in built.sources
        ]
        draft.sent = providers.user_message(title, built.priority_label, seen)
        draft.replacements = redactor.replacements
        draft.redactions = len(redactor.replacements)  # values hidden, not occurrences
        draft.sent_bytes = len((providers.SYSTEM_PROMPT + draft.sent).encode("utf-8"))
    draft.save()
    audit(
        "assistant.draft_requested",
        request=request,
        actor=user,
        organization=organization,
        target=finding,
        draft=draft.pk,
        provider=provider,
        model=draft.model,
        destination=state.destination,
        sent_bytes=draft.sent_bytes,
        redactions=draft.redactions,
    )
    if provider == Provider.OFFLINE:
        finish(draft, providers.offline(built), steps=built.steps)
    else:
        transaction.on_commit(lambda: background.start(tasks.write_draft, draft.pk))
    return draft


def finish(draft: Draft, answer: dict, *, steps: list[str], model: str = "") -> Draft:
    """Check an answer and keep it: a draft for a person to review, or failed with reasons."""
    restored = redaction.restore_answer(checks.normalize(answer)[0], draft.replacements or {})
    results = checks.run(restored, sources=draft.sources, steps=steps, references=draft.references)
    draft.checks = [result.as_dict() for result in results]
    draft.answer = restored
    draft.finished_at = timezone.now()
    if model:
        draft.model = model[:120]
    if checks.passed(results):
        draft.status = Draft.Status.DRAFT
        draft.error = ""
    else:
        draft.status = Draft.Status.FAILED
        draft.error = "The answer failed a check, so it is not shown as advice."
    draft.save()
    audit(
        "assistant.draft_answered",
        organization=draft.organization,
        target=draft.finding,
        draft=draft.pk,
        provider=draft.provider,
        status=draft.status,
        failed=[result.id for result in results if not result.passed],
    )
    return draft


def step_ids(draft: Draft) -> list[str]:
    return [source["id"] for source in draft.sources if source.get("kind") == "step"]


def write(draft_id: int) -> Draft | None:
    """The background part: ask the model, then check and keep its answer."""
    draft = Draft.objects.select_related("organization", "finding").filter(pk=draft_id).first()
    if draft is None or draft.status != Draft.Status.PENDING:
        return draft
    try:
        answer, model = providers.write(draft.provider, providers.SYSTEM_PROMPT, draft.sent)
    except providers.ProviderError as exc:
        draft.status = Draft.Status.FAILED
        draft.error = str(exc)[:300]
        draft.finished_at = timezone.now()
        draft.save(update_fields=["status", "error", "finished_at"])
        audit(
            "assistant.draft_answered",
            organization=draft.organization,
            target=draft.finding,
            draft=draft.pk,
            provider=draft.provider,
            status=draft.status,
            error=draft.error,
        )
        return draft
    return finish(draft, answer, steps=step_ids(draft), model=model)


def review(draft: Draft, *, decision: str, user=None, request=None) -> Draft:
    if draft.status not in (Draft.Status.DRAFT, Draft.Status.REVIEWED):
        raise AssistantError("Only a finished draft can be reviewed or discarded.")
    if decision == "reviewed":
        draft.status = Draft.Status.REVIEWED
        draft.reviewed_by = user
        draft.reviewed_at = timezone.now()
    elif decision == "discarded":
        draft.status = Draft.Status.DISCARDED
    else:
        raise AssistantError("Unknown decision.")
    draft.save(update_fields=["status", "reviewed_by", "reviewed_at"])
    audit(
        f"assistant.draft_{decision}",
        request=request,
        actor=user,
        organization=draft.organization,
        target=draft.finding,
        draft=draft.pk,
        provider=draft.provider,
    )
    return draft
