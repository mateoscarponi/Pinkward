"""Chain the audit events written before the log became tamper-evident (ADR 0008).

Existing events are chained in the order they were written (time, then id), one chain per
organization and one for the platform, with the same canonical hash as new events.
"""

import hashlib
import json

from django.db import migrations

VERSION = 1
GENESIS = "0" * 64


def _digest(event) -> str:
    # Must stay identical to core.audit_chain.content() for chain version 1.
    content = {
        "v": VERSION,
        "chain": event.chain,
        "sequence": event.sequence,
        "created_at": event.created_at.isoformat(timespec="microseconds"),
        "action": event.action,
        "actor": event.actor_ref,
        "target_type": event.target_type,
        "target_id": event.target_id,
        "ip_address": event.ip_address or "",
        "details": event.details,
        "previous_hash": event.previous_hash,
    }
    text = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def forwards(apps, schema_editor):
    AuditEvent = apps.get_model("core", "AuditEvent")
    AuditChainHead = apps.get_model("core", "AuditChainHead")
    heads = {}
    for event in AuditEvent.objects.order_by("created_at", "pk").iterator():
        chain = f"org:{event.organization_id}" if event.organization_id else "platform"
        sequence, previous = heads.get(chain, (0, GENESIS))
        event.chain = chain
        event.sequence = sequence + 1
        event.previous_hash = previous
        event.actor_ref = str(event.actor_id) if event.actor_id else ""
        event.save(update_fields=["chain", "sequence", "previous_hash", "actor_ref"])
        stored = AuditEvent.objects.get(pk=event.pk)
        event.hash = _digest(stored)
        AuditEvent.objects.filter(pk=event.pk).update(hash=event.hash)
        heads[chain] = (event.sequence, event.hash)
    for chain, (sequence, digest) in heads.items():
        AuditChainHead.objects.update_or_create(
            chain=chain, defaults={"sequence": sequence, "hash": digest}
        )


class Migration(migrations.Migration):
    dependencies = [("core", "0002_audit_chain")]

    operations = [migrations.RunPython(forwards, migrations.RunPython.noop)]
