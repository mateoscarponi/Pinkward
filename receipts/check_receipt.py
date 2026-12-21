"""Check a Pinkward receipt of a fixed problem, on your own computer, with no connection.

    pip install cryptography
    python check_receipt.py receipt.json keys.json

``keys.json`` holds the public keys. Get it from the platform's own address, never from the person
who gave you the receipt: whoever writes a false receipt can also write a false key.

The platform uses this same file for its own page, so both always give the same answer. It needs
nothing else of Pinkward.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PAYLOAD_TYPE = "application/vnd.pinkward.fix-receipt.v1+json"
FORMAT = "pinkward-fix-receipt/v1"
MAX_BYTES = 64 * 1024
TRUSTED = ("in use", "replaced")


class NotValid(Exception):
    """The file is not a receipt this key signed, or it was changed."""


# --- Reading, strictly: two programs must never read the same file in two ways -------------------


def _no_twins(pairs):
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("a name appears twice")
    return found


def _no_constants(name):
    raise ValueError(f"{name} is not JSON")


def strict_json(data: bytes, what: str) -> dict:
    if len(data) > MAX_BYTES:
        raise NotValid(f"The {what} is too large.")
    try:
        found = json.loads(
            data.decode("utf-8"), object_pairs_hook=_no_twins, parse_constant=_no_constants
        )
    except (ValueError, RecursionError):
        raise NotValid(f"The {what} cannot be read.") from None
    if not isinstance(found, dict):
        raise NotValid(f"The {what} cannot be read.")
    return found


def _bytes(value, what: str) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise NotValid(f"The {what} cannot be read.") from None
    if base64.b64encode(raw).decode("ascii") != value:
        raise NotValid(f"The {what} cannot be read.")
    return raw


def message(payload_type: str, payload: bytes) -> bytes:
    """What the signature covers: DSSE's encoding of the type and the exact bytes."""
    kind = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def read_keys(data: bytes) -> dict[str, dict]:
    """The published keys, by id. An entry that does not hold together stops everything."""
    rows = strict_json(data, "file of keys").get("keys")
    if not isinstance(rows, list):
        raise NotValid("The file of keys cannot be read.")
    keys = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("algorithm") != "Ed25519":
            raise NotValid("The file of keys has a kind of key this program does not know.")
        public = _bytes(row.get("public_key"), "public key")
        if len(public) != 32 or hashlib.sha256(public).hexdigest() != row.get("keyid"):
            raise NotValid("The file of keys has a key that does not match its id.")
        if row["keyid"] in keys:
            raise NotValid("The file of keys has the same key twice.")
        keys[row["keyid"]] = {"public": public, "state": row.get("state")}
    return keys


def open_signed(data: bytes, keys: dict[str, dict], payload_type: str, what: str) -> dict:
    """The signed content of a file, only if a trusted key signed exactly those bytes."""
    envelope = strict_json(data, what)
    if set(envelope) != {"payloadType", "payload", "signatures"}:
        raise NotValid(f"This is not a Pinkward {what}.")
    if envelope["payloadType"] != payload_type:
        raise NotValid(f"This is not a Pinkward {what}.")
    signatures = envelope["signatures"]
    if (
        not isinstance(signatures, list)
        or len(signatures) != 1
        or not isinstance(signatures[0], dict)
        or set(signatures[0]) != {"keyid", "sig"}
        or not isinstance(signatures[0]["keyid"], str)
    ):
        raise NotValid(f"The {what} must have one signature.")
    payload = _bytes(envelope["payload"], what)
    signature = _bytes(signatures[0]["sig"], "signature")
    key = keys.get(signatures[0]["keyid"])
    if key is None:
        raise NotValid("It was signed with a key that is not in the list of this platform's keys.")
    if key["state"] == "leaked":
        raise NotValid("It was signed with a key that leaked: anyone could have written it.")
    if key["state"] not in TRUSTED:
        raise NotValid("It was signed with a key this platform no longer trusts.")
    try:
        Ed25519PublicKey.from_public_bytes(key["public"]).verify(
            signature, message(payload_type, payload)
        )
    except InvalidSignature:
        raise NotValid(f"The signature does not match: the {what} was changed.") from None
    return strict_json(payload, what)


def check(data: bytes, keys: dict[str, dict]) -> dict:
    """What the receipt says, only if this platform signed it."""
    receipt = open_signed(data, keys, PAYLOAD_TYPE, "receipt")
    if receipt.get("format") != FORMAT:
        raise NotValid("This version of the receipt is not known here.")
    return receipt


# --- Saying it ----------------------------------------------------------------------------------


def describe(receipt: dict) -> list[tuple[str, list[tuple[str, str]]]]:
    """The receipt in plain words, the same on the page, on paper and in a terminal."""
    tested, said = receipt["tested"], receipt["declared"]
    system = receipt["system"]
    if system["shown"]:
        name = f"{system['name']}, " if system["name"] else ""
        which = f"{name}address {system['address']}"
    else:
        which = "Not shown: the organization chose not to say which system this is."
    checked = [
        ("Problem", tested["problem"]),
        ("Where", tested["service"]),
        ("System", which),
        ("Tested on", tested["at"]),
        ("Result", tested["result"]),
        ("How we know", tested["how"]),
        ("Tested from", tested["tested_from"]),
    ]
    if tested["control"]:
        checked.append(("The system is theirs", tested["control"]))
    declared = [("Organization", said["organization"])]
    declared += [("The system is theirs", said["control"])] if said["control"] else []
    declared += [("Signs of an intrusion", said["intrusion"])] if said["intrusion"] else []
    return [("Checked by a test", checked), ("Said by a person, not tested", declared)]


def _plain(text) -> str:
    """Nothing in a receipt can move the cursor or change the colours of a terminal."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(text))


def report(receipt: dict) -> str:
    lines = ["The signature is right: this platform wrote it and nobody changed it.", ""]
    if receipt["training"]:
        lines += ["TRAINING EXAMPLE: no real system was tested.", ""]
    for heading, rows in describe(receipt):
        lines += [heading, *(f"  {label}: {_plain(value)}" for label, value in rows), ""]
    lines += ["What it does not say", *(f"  - {_plain(line)}" for line in receipt["limits"]), ""]
    lines.append(f"Receipt {_plain(receipt['id'])}, made on {_plain(receipt['made_at'])}")
    return "\n".join(lines)


def main(arguments: list[str]) -> int:
    if len(arguments) != 2:
        print("Use: python check_receipt.py receipt.json keys.json")
        return 2
    try:
        receipt, keys = (Path(name).read_bytes() for name in arguments)
        print(report(check(receipt, read_keys(keys))))
    except (NotValid, OSError) as problem:
        print(f"NOT VALID. {problem}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
