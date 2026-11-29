"""Normalisation and validation of scope values (networks and domains)."""

from __future__ import annotations

import ipaddress
import re

from django.conf import settings
from django.core.exceptions import ValidationError

# Largest networks that may be claimed at all (attestation). Self-service proofs are stricter.
MIN_PREFIX = {4: 16, 6: 32}
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def normalize_network(raw: str) -> str:
    try:
        network = ipaddress.ip_network(raw.strip(), strict=False)
    except ValueError as exc:
        raise ValidationError("Enter a valid IPv4 or IPv6 network, e.g. 203.0.113.0/24.") from exc
    if network.prefixlen < MIN_PREFIX[network.version]:
        raise ValidationError(
            f"Networks larger than /{MIN_PREFIX[network.version]} cannot be claimed. "
            "Split the range into smaller scopes."
        )
    if not network.is_global and not (
        settings.ALLOW_DOCUMENTATION_RANGES and _is_documentation(network)
    ):
        raise ValidationError("Only publicly routable networks can be claimed.")
    return str(network)


def _is_documentation(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    documentation = [
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
        ipaddress.ip_network("2001:db8::/32"),
    ]
    return any(network.version == doc.version and network.subnet_of(doc) for doc in documentation)


def normalize_domain(raw: str) -> str:
    value = raw.strip().lower().rstrip(".")
    if value.startswith("*."):
        raise ValidationError("Wildcards are not allowed; claim the parent domain instead.")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise ValidationError("Use a network scope for IP addresses.")
    try:
        ascii_value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValidationError("Enter a valid domain name.") from exc
    labels = ascii_value.split(".")
    if len(labels) < 2 or len(ascii_value) > 253 or not all(_LABEL.match(lbl) for lbl in labels):
        raise ValidationError("Enter a valid domain name, e.g. example.org.")
    if labels[-1].isdigit():
        raise ValidationError("Enter a valid domain name, e.g. example.org.")
    return ascii_value
