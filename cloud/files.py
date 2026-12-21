"""Cloud accounts read from lists their owner uploads: Azure and Google Cloud (ADR 0026).

No credential and no connection: a person runs read-only commands of the provider's own program and
uploads what they print. An administrator says the account is theirs, which goes to the activity
record. A list is somebody's word, so what it closes is never called verified.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from django.db import IntegrityError, transaction

from core.audit import record
from inventory.importers import ImportFormatError, clean_text, decode_upload
from inventory.models import Asset
from inventory.scanners import read_json
from inventory.scope_lock import ScopeIndex

from . import analysis, services
from .models import CloudAccount, CloudCheck
from .providers import azure, google
from .providers.base import Machine, Snapshot
from .providers.files import TooMuch
from .services import CloudError

MAX_BYTES = 10 * 1024 * 1024
MAX_ITEMS = 5_000
READERS = {CloudAccount.Provider.AZURE: azure, CloudAccount.Provider.GOOGLE: google}
WRONG_ID = {
    CloudAccount.Provider.AZURE: (
        "An Azure subscription ID looks like 00000000-0000-0000-0000-000000000000."
    ),
    CloudAccount.Provider.GOOGLE: (
        "Write the project ID, not its name or number. It has lowercase letters, digits and dashes."
    ),
}


def lists_for(account: CloudAccount) -> list[dict]:
    """Each list to upload, with the command that writes it."""
    reader = READERS[account.provider]
    return [
        {"id": key, "label": label, "command": reader.command(key, account.account_id)}
        for key, (label, _) in reader.LISTS.items()
    ]


def declare(
    organization, *, provider, account_id, label, is_ours, user, request=None
) -> CloudAccount:
    if organization.is_training:
        raise CloudError("Training organizations read one recorded account.")
    reader = READERS.get(provider)
    if reader is None:
        raise CloudError("Choose Azure or Google Cloud.")
    account_id = (account_id or "").strip().lower()
    if not reader.ACCOUNT_ID.fullmatch(account_id):
        raise CloudError(WRONG_ID[provider])
    if not is_ours:
        raise CloudError("Confirm that the account belongs to your organization.")
    try:
        with transaction.atomic():
            account = CloudAccount.objects.create(
                organization=organization,
                provider=provider,
                account_id=account_id,
                label=clean_text(label, 80),
                access=CloudAccount.Access.FILE,
                external_id=secrets.token_hex(20),  # unique, and never used without a role
                created_by=user,
            )
    except IntegrityError:
        raise CloudError("This account is already here.") from None
    record(
        "cloud.account_declared",
        request=request,
        actor=user,
        organization=organization,
        target=account,
        provider=provider,
        account=account_id,
    )
    return account


def _entries(label: str, data: bytes) -> list:
    if len(data) > MAX_BYTES:
        raise CloudError(f"{label}: the file is larger than {MAX_BYTES // (1024 * 1024)} MB.")
    try:
        entries = read_json(decode_upload(data).getvalue())
    except ImportFormatError as exc:
        raise CloudError(f"{label}: {exc}") from None
    if not isinstance(entries, list) or not all(isinstance(item, dict) for item in entries):
        raise CloudError(f"{label}: this is not the list that the command writes.")
    if len(entries) > MAX_ITEMS:
        raise CloudError(f"{label}: more than {MAX_ITEMS:,} entries.")
    return entries


def read_lists(
    account: CloudAccount, uploads: dict[str, bytes], *, user, request=None
) -> tuple[CloudCheck, int]:
    """A check from the lists. Returns it with how many entries belong to another account."""
    reader = READERS[account.provider]
    if not uploads:
        raise CloudError("Choose at least one list.")
    lists = {key: _entries(reader.LISTS[key][0], data) for key, data in uploads.items()}
    try:
        snapshot, refused = reader.read(account.account_id, lists)
    except TooMuch:
        raise CloudError(
            "There are too many machines and firewall rules for one upload. Nothing was read."
        ) from None
    if refused:
        snapshot.complete.clear()  # perhaps the wrong file: it does not show that things are gone
    places = [*snapshot.machines, *snapshot.addresses, *snapshot.storage]
    snapshot.regions = sorted({place.region for place in places if place.region})
    check = services.start_check(
        account, trigger=CloudCheck.Trigger.UPLOAD, user=user, request=request
    )
    return services.store(check, snapshot), refused


@dataclass(frozen=True)
class PublicAddress:
    ip: str
    region: str
    holder: str
    listed: bool  # already in the inventory, or inside a verified network
    state: str  # "open", "closed", "off", "free" or "unknown"
    ports: tuple[str, ...] = ()
    critical: bool = False


def _state(machine: Machine, exposure) -> str:
    if not machine.may_answer:
        return "off"
    if exposure:
        return "open"
    return "closed" if machine.rules_known else "unknown"


def public_addresses(account: CloudAccount, snapshot: Snapshot) -> list[PublicAddress]:
    """Every public address of the account: the ones nobody listed first, then the open ones."""
    exposures = {e.identifier: e for e in analysis.machine_exposures(snapshot)}
    scopes = ScopeIndex(account.organization.scopes.active())
    held = [(ip, m) for m in snapshot.machines for ip in m.addresses]
    ips = [ip for ip, _ in held] + [address.ip for address in snapshot.addresses]
    services_seen = set(
        Asset.objects.filter(
            organization=account.organization, kind=Asset.Kind.SERVICE, ip__in=ips
        ).values_list("ip", flat=True)
    )

    def is_listed(ip: str) -> bool:
        return ip in services_seen or scopes.match(ip, "") is not None

    rows = []
    for ip, machine in held:
        exposure = exposures.get(ip)
        rows.append(
            PublicAddress(
                ip=ip,
                region=machine.region,
                holder=machine.name or machine.id,
                listed=is_listed(ip),
                state=_state(machine, exposure),
                ports=tuple(exposure.details["ports"]) if exposure else (),
                critical=bool(exposure and exposure.signals["critical_port"]),
            )
        )
    for address in snapshot.addresses:
        rows.append(
            PublicAddress(
                ip=address.ip,
                region=address.region,
                holder=address.attached_to,
                listed=is_listed(address.ip),
                state="unknown" if address.attached_to else "free",
            )
        )
    return sorted(rows, key=lambda row: (row.listed, row.state != "open", row.ip))
