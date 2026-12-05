"""Reading DMARC reports from the mailbox the rua address delivers to (ADR 0012).

Off unless ``DMARC_IMAP_HOST``, ``DMARC_IMAP_USER`` and ``DMARC_IMAP_PASSWORD`` are set in the
environment. The mailbox is the operator's, like the mail relay of the notifications: the
connection uses implicit TLS (port 993, RFC 8314) with a verified certificate, reads unread
messages only, marks each one as read after its attachments were imported, and never deletes
anything. Each report goes to every organization that verified its domain; training
organizations never receive live data. Errors keep their kind only, never the server's words.
"""

from __future__ import annotations

import contextlib
import email
import imaplib
import logging
import re
import ssl
from email import policy as email_policy

from django.conf import settings
from django.utils import timezone

from core.audit import record as audit
from scopes.models import Scope

from . import reports, services
from .models import MailboxRun, MailDomain, ReportImport

logger = logging.getLogger(__name__)
# Parts without a report's file name are read only with one of these types.
ATTACHMENT_TYPES = frozenset(
    {
        "application/gzip",
        "application/x-gzip",
        "application/zip",
        "application/x-zip-compressed",
        "application/xml",
        "text/xml",
    }
)
MAX_ATTACHMENTS = 10
_SIZE = re.compile(rb"RFC822\.SIZE (\d+)")


class MailboxError(Exception):
    """What went wrong, in words that are safe to store and show."""


def configured() -> bool:
    return bool(
        settings.DMARC_IMAP_HOST and settings.DMARC_IMAP_USER and settings.DMARC_IMAP_PASSWORD
    )


def connect():
    context = ssl.create_default_context()
    return imaplib.IMAP4_SSL(
        settings.DMARC_IMAP_HOST,
        settings.DMARC_IMAP_PORT,
        ssl_context=context,
        timeout=settings.DMARC_IMAP_TIMEOUT,
    )


def _ok(answer, what: str):
    status, data = answer
    if status != "OK":
        raise MailboxError(what)
    return data


def attachments(raw: bytes) -> list[tuple[str, bytes]]:
    """The files of one message that may hold a report."""
    message = email.message_from_bytes(raw, policy=email_policy.default)
    found = []
    for part in message.walk():
        if part.is_multipart():
            continue
        name = (part.get_filename() or "").rsplit("/", 1)[-1][:200]
        content_type = part.get_content_type()
        if not name.lower().endswith((".xml", ".gz", ".zip")) and (
            content_type not in ATTACHMENT_TYPES
        ):
            continue
        payload = part.get_payload(decode=True)
        if payload:
            found.append((name or "attachment", payload))
        if len(found) >= MAX_ATTACHMENTS:
            break
    return found


def _route(parsed: reports.Report) -> list:
    """Every organization, outside training, that verified the report's domain or a domain it
    is under."""
    from orgs.models import Organization

    labels = parsed.domain.split(".")
    names = [".".join(labels[index:]) for index in range(len(labels))]
    ids = (
        Scope.objects.active()
        .filter(kind=Scope.Kind.DOMAIN, value__in=names, organization__is_training=False)
        .values_list("organization_id", flat=True)
    )
    return list(Organization.objects.filter(pk__in=list(ids)).order_by("pk"))


def _import(run: MailboxRun, name: str, data: bytes, batches: dict, touched: dict) -> None:
    found, problems = reports.read(data, name)
    run.errors.extend(problems)
    for parsed in found:
        organizations = _route(parsed)
        if not organizations:
            run.unmatched += 1
            continue
        for organization in organizations:
            batch = batches.get(organization.pk)
            if batch is None:
                batch = ReportImport.objects.create(
                    organization=organization, source=ReportImport.Source.MAILBOX
                )
                batches[organization.pk] = batch
            batch.files += 1
            outcome = services.store(organization, parsed, imported_in=batch, filename=name)
            if outcome.stored is not None:
                batch.reports += 1
                batch.skipped_rows += parsed.skipped_rows
                run.reports += 1
                touched.setdefault(organization.pk, (organization, set()))[1].add(
                    outcome.stored.domain_id
                )
            elif outcome.duplicate:
                batch.duplicates += 1
                run.duplicates += 1


def _read_messages(client, run: MailboxRun, batches: dict, touched: dict) -> None:
    _ok(client.login(settings.DMARC_IMAP_USER, settings.DMARC_IMAP_PASSWORD), "login refused")
    _ok(client.select(settings.DMARC_IMAP_FOLDER), "folder not found")
    data = _ok(client.uid("SEARCH", None, "UNSEEN"), "search refused")
    uids = (data[0] or b"").split()[: settings.DMARC_IMAP_MAX_MESSAGES]
    for uid in uids:
        answer = _ok(client.uid("FETCH", uid, "(RFC822.SIZE)"), "size refused")
        size = None
        for part in answer:
            match = _SIZE.search(_bytes(part))
            if match:
                size = int(match.group(1))
                break
        if size is None or size > settings.DMARC_IMAP_MAX_MESSAGE_BYTES:
            run.errors.append("A message larger than the limit was marked as read and skipped.")
        else:
            answer = _ok(client.uid("FETCH", uid, "(BODY.PEEK[])"), "message refused")
            raw = next((part[1] for part in answer if isinstance(part, tuple)), b"")
            run.messages += 1
            for name, content in attachments(raw):
                run.attachments += 1
                _import(run, name, content, batches, touched)
        _ok(client.uid("STORE", uid, "+FLAGS", "(\\Seen)"), "flag refused")


def _bytes(part) -> bytes:
    if isinstance(part, tuple):
        return part[0] if isinstance(part[0], bytes) else b""
    return part if isinstance(part, bytes) else b""


def read(*, opener=None) -> MailboxRun | None:
    """One read of the mailbox. ``None`` when no mailbox is configured."""
    if not configured():
        return None
    opener = opener or connect
    run = MailboxRun.objects.create(started_at=timezone.now(), errors=[])
    batches: dict = {}
    touched: dict = {}
    client = None
    try:
        client = opener()
        _read_messages(client, run, batches, touched)
    except MailboxError as exc:
        run.errors.append(f"The mailbox could not be read: {exc}.")
    except (imaplib.IMAP4.error, ssl.SSLError, OSError) as exc:
        run.errors.append(f"The mailbox could not be read: {type(exc).__name__}.")
        logger.warning("DMARC mailbox: %s", type(exc).__name__)
    finally:
        if client is not None:
            with contextlib.suppress(imaplib.IMAP4.error, OSError):
                client.logout()
    for batch in batches.values():
        batch.save()
    for organization, domains in touched.values():
        try:
            services.refresh(organization, MailDomain.objects.filter(pk__in=domains))
        except Exception:
            logger.exception("DMARC refresh failed for organization %s", organization.pk)
    run.errors = run.errors[: services.MAX_ERRORS]
    run.finished_at = timezone.now()
    run.save()
    for batch in batches.values():
        audit(
            "dmarc.import",
            organization=batch.organization,
            target=batch,
            source=ReportImport.Source.MAILBOX,
            files=batch.files,
            reports=batch.reports,
            duplicates=batch.duplicates,
        )
    audit(
        "dmarc.mailbox",
        target=run,
        messages=run.messages,
        reports=run.reports,
        duplicates=run.duplicates,
        unmatched=run.unmatched,
        errors=len(run.errors),
    )
    return run
