"""The platform's signature: one Ed25519 key, for what must not change unnoticed (ADR 0025).

It signs the rules of engagement, which the egress guard checks before each connection, and the
receipts of verified fixes, which anyone can check with the public key and no connection.

* There is one algorithm and no field that chooses it, so nothing in a signed file can pick a
  weaker one.
* What is signed always starts with its type (the DSSE encoding), so a signature made for one use
  never passes for another.
* A key is trusted only if its row opens with the platform's own secret, never because the row, or
  the file being checked, says so.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from typing import NamedTuple

from cryptography.exceptions import InvalidSignature
from cryptography.fernet import InvalidToken
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from django.db import IntegrityError, transaction
from django.utils import timezone

from .models import SigningKey
from .sealing import box

ALGORITHM = "Ed25519"
# Changing it orphans every stored key.
_PURPOSE = b"signing key of the platform, version 1"


class NoKey(Exception):
    """The key in use cannot sign: its private part is not there."""


class Opened(NamedTuple):
    public: bytes
    private: bytes | None


def canonical(content: dict) -> bytes:
    """One content, one sequence of bytes: sorted keys, no spaces, UTF-8, no NaN."""
    return json.dumps(
        content, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode()


def message(payload_type: str, payload: bytes) -> bytes:
    """DSSE's encoding (R40.1). ``receipts/check_receipt.py`` has its own copy, to work alone."""
    kind = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def keyid_of(public: bytes) -> str:
    return hashlib.sha256(public).hexdigest()


# --- Keys ---------------------------------------------------------------------------------------


def _close(part: str, raw: bytes) -> str:
    return box(_PURPOSE).encrypt(json.dumps({part: raw.hex()}).encode()).decode("ascii")


def open_key(row) -> Opened | None:
    """What the row holds, or None if the platform's secret does not open it."""
    if not row.sealed or row.leaked_at:
        return None
    try:
        held = json.loads(box(_PURPOSE).decrypt(row.sealed.encode()))
    except InvalidToken:
        return None
    private = bytes.fromhex(held["private"]) if "private" in held else None
    public = (
        Ed25519PrivateKey.from_private_bytes(private).public_key().public_bytes_raw()
        if private
        else bytes.fromhex(held["public"])
    )
    return Opened(public, private) if keyid_of(public) == row.keyid else None


def replace_key(*, leaked=False, keys=SigningKey):
    """Put a new key in use. What the old one signed stays good, unless the old one leaked."""
    now = timezone.now()
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes_raw()
    with transaction.atomic():
        for old in keys.objects.select_for_update().filter(in_use=True):
            opened = open_key(old)
            old.in_use, old.replaced_at = False, now
            old.leaked_at = now if leaked else old.leaked_at
            if leaked:
                old.sealed = ""
            elif opened:  # what cannot be opened stays: the operator may still find the secret
                old.sealed = _close("public", opened.public)
            old.save(update_fields=["in_use", "replaced_at", "leaked_at", "sealed"])
        return keys.objects.create(
            keyid=keyid_of(public),
            public_key=base64.b64encode(public).decode("ascii"),
            sealed=_close("private", private.private_bytes_raw()),
            in_use=True,
        )


def _key_in_use(keys) -> tuple[str, bytes]:
    row = keys.objects.filter(in_use=True).first()
    opened = open_key(row) if row else None
    if opened is None:  # the first signature, or the platform's secret changed and the old is gone
        try:
            row = replace_key(keys=keys)
        except IntegrityError:  # another process made it a moment before
            row = keys.objects.get(in_use=True)
        opened = open_key(row)
    if opened is None or opened.private is None:
        raise NoKey("The signing key cannot be opened. Run: manage.py signing_key --new")
    return row.keyid, opened.private


def close_again() -> int:
    """Encrypt every key with the newest ``DJANGO_SECRET_KEY``. Returns how many could not be."""
    lost = 0
    for row in SigningKey.objects.filter(leaked_at__isnull=True):
        opened = open_key(row)
        if opened is None:
            lost += 1
            continue
        keep = row.in_use and opened.private
        row.sealed = _close("private", opened.private) if keep else _close("public", opened.public)
        row.save(update_fields=["sealed"])
    return lost


def published() -> list[dict]:
    """Every key, for whoever checks a signature: also the replaced ones, and which leaked."""
    rows = []
    for row in SigningKey.objects.all():
        if row.leaked_at:
            state = "leaked"
        elif open_key(row) is None:
            state = "not trusted"
        else:
            state = "in use" if row.in_use else "replaced"
        rows.append(
            {
                "keyid": row.keyid,
                "algorithm": ALGORITHM,
                "public_key": row.public_key,
                "state": state,
                "made_on": row.created_at.date().isoformat(),
                "replaced_on": row.replaced_at.date().isoformat() if row.replaced_at else "",
            }
        )
    return rows


# --- Signatures ---------------------------------------------------------------------------------


def sign(payload_type: str, payload: bytes, *, keys=SigningKey) -> tuple[str, bytes]:
    """The id of the key in use and its signature. The first call makes the key."""
    keyid, private = _key_in_use(keys)
    signer = Ed25519PrivateKey.from_private_bytes(private)
    return keyid, signer.sign(message(payload_type, payload))


def envelope(payload_type: str, content: dict) -> str:
    """``content`` in a DSSE file that anyone can check with the public key and no connection."""
    payload = canonical(content)
    keyid, signature = sign(payload_type, payload)
    encoded = (base64.b64encode(part).decode("ascii") for part in (payload, signature))
    return json.dumps(
        {
            "payloadType": payload_type,
            "payload": next(encoded),
            "signatures": [{"keyid": keyid, "sig": next(encoded)}],
        },
        indent=2,
    )


def verify(payload_type: str, payload: bytes, keyid: str, signature: bytes) -> bool:
    row = SigningKey.objects.filter(keyid=keyid).first()
    opened = open_key(row) if row else None
    if opened is None:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(opened.public).verify(
            signature, message(payload_type, payload)
        )
    except InvalidSignature:
        return False
    return True


def seal(payload_type: str, content: dict, *, keys=SigningKey) -> str:
    """A signature over the content of a row, to keep next to it."""
    keyid, signature = sign(payload_type, canonical(content), keys=keys)
    return f"{keyid}:{base64.b64encode(signature).decode('ascii')}"


def holds(payload_type: str, content: dict, seal: str) -> bool:
    """Whether the row still says what was signed. An empty or damaged seal never holds."""
    keyid, _, encoded = seal.partition(":")
    try:
        signature = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        return False
    return verify(payload_type, canonical(content), keyid, signature)
