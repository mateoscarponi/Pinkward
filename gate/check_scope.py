"""Ask a signed Pinkward scope file whether a program may touch a system, with no connection.

    pip install cryptography
    python check_scope.py scope.json keys.json 192.0.2.10 443 http_read
    python check_scope.py scope.json keys.json www.example.com 443 http_read --address 192.0.2.10

It needs ``check_receipt.py`` of the same platform in the same folder. Get ``keys.json`` from the
platform's own address, never from whoever gave you the scope file.

The end code is 0 only for yes. No is 1, and a mistake in the command is 2: treat both as no.

This program answers; it stops nobody. It does not know if the organization pressed its emergency
stop after making the file. When you can, ask the platform instead.
"""

from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

if __package__:
    from receipts import check_receipt
else:
    import check_receipt

PAYLOAD_TYPE = "application/vnd.pinkward.scope.v1+json"
FORMAT = "pinkward-scope/v1"
WHAT = "scope file"
# Every kind of touch there is here, and the level of the signed rules it needs. Whatever changes a
# system, tries a password or could stop a service is not in the list, so the answer is always no.
ACTIONS = {
    "connect": 1,  # open a TCP connection and read what the system says first
    "http_read": 1,  # GET or HEAD of a page, without signing in
    "check": 2,  # one harmless question to a service that is not a web server
    "http_check": 2,  # one harmless question to a web server
}
HIGHEST = 2  # level 3 is never for another program
WEB_PORTS = (80, 443)
_NAME = re.compile(r"(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+[a-z][a-z0-9-]{0,62}(?<!-)")


class No(Exception):
    """The answer is no, and this is why."""


def read_target(text: str):
    """An address or a name, only in its one normal spelling: another program could read a strange
    one (``0x7f.1``, ``010.0.0.1``, ``user@host``) as a different system."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        if len(text) <= 253 and _NAME.fullmatch(text):
            return text
        raise No("Give only an address or a name in small letters, no http:// or port.") from None
    if str(address) != text or getattr(address, "scope_id", None):
        raise No("Write the address in its normal, short form.")
    if address.version == 6 and address.ipv4_mapped:
        raise No("Write the address in its normal, short form.")
    return address


def is_listed(target, entries) -> bool:
    """Whether an address or a name is inside one of ``entries``."""
    if isinstance(target, str):
        return any(target == entry or target.endswith("." + entry) for entry in entries)
    for entry in entries:
        try:
            network = ipaddress.ip_network(entry)
        except ValueError:
            continue  # a name
        if network.version == target.version and target in network:
            return True
    return False


def _public(address) -> bool:
    return address.is_global and not address.is_multicast


def _open_now(scope: dict, now: datetime) -> bool:
    if now >= datetime.fromisoformat(scope["until"]):
        return False
    if scope["hours"] is None:
        return True
    start, end = scope["hours"]
    current = now.strftime("%H:%M:%S")
    return start <= current <= end if start <= end else current >= start or current <= end


def decide(said: dict, target: str, port: int, action: str, *, address=None, now=None) -> str:
    """Why the answer is yes. Raises ``No`` with the reason otherwise."""
    now = now or datetime.now(UTC)
    if not datetime.fromisoformat(said["from"]) <= now < datetime.fromisoformat(said["until"]):
        raise No("Today is outside the dates of this file. Ask for a new one.")
    if action not in ACTIONS:
        raise No(f"Only these are ever allowed: {', '.join(ACTIONS)}.")
    found = read_target(target)
    name = found if isinstance(found, str) else ""
    if name:
        if address is None:
            raise No("Give also the address you will connect to, with --address.")
        found = read_target(address)
        if isinstance(found, str):
            raise No("--address must be an address, not a name.")
    if (name and is_listed(name, said["never"])) or is_listed(found, said["never"]):
        raise No("The organization said never to touch this.")
    if port in said["never_ports"]:
        raise No("Equipment that moves things or keeps people safe uses this port.")
    why = "This is outside what the file allows."
    for scope in said["scopes"]:
        if scope["kind"] == "cidr":
            inside = is_listed(found, [scope["value"]])
        else:
            web = port in WEB_PORTS and action.startswith("http") and _public(found)
            inside = bool(name) and web and is_listed(name, [scope["value"]])
        if not inside:
            continue
        if min(scope["level"], HIGHEST) < ACTIONS[action]:
            why = "The signed rules do not go as far as this action."
        elif not _open_now(scope, now):
            why = "It is outside the hours or the dates the organization signed."
        else:
            return f"Inside {scope['value']}. At most {scope['per_minute']} connections a minute."
    raise No(why)


def read_scope(data: bytes, keys: dict) -> dict:
    said = check_receipt.open_signed(data, keys, PAYLOAD_TYPE, WHAT)
    if said.get("format") != FORMAT:
        raise check_receipt.NotValid("This version of the scope file is not known here.")
    return said


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="check_scope.py", description="May I touch this system?")
    parser.add_argument("scope", type=Path)
    parser.add_argument("keys", type=Path)
    parser.add_argument("target", help="an address or a name")
    parser.add_argument("port", type=int)
    parser.add_argument("action", help=", ".join(ACTIONS))
    parser.add_argument("--address", help="for a name: the address you will connect to")
    asked = parser.parse_args(arguments)
    try:
        keys = check_receipt.read_keys(asked.keys.read_bytes())
        said = read_scope(asked.scope.read_bytes(), keys)
        why = decide(said, asked.target, asked.port, asked.action, address=asked.address)
    except (No, check_receipt.NotValid, OSError) as problem:
        print(f"NO. {problem}")
        return 1
    print(f"YES, for one connection now. {why}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
