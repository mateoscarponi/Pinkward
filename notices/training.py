"""Recorded contacts for training organizations.

Their findings sit on documentation names and addresses (example.com, RFC 5737): a contact
lookup answers from here instead of fetching security.txt files or asking RDAP servers about
names that belong to someone else.
"""

from __future__ import annotations

from .contacts import Contact, role_mailboxes

NOTE = "Recorded answer for the training scenario."


def discover(*, ip: str = "", hostname: str = "") -> list[Contact]:
    found: list[Contact] = []
    domain = hostname.split(".", 1)[1] if hostname.count(".") >= 2 else hostname
    if hostname:
        found.append(
            Contact(
                f"security@{domain}",
                "security_txt",
                f"https://{hostname}/.well-known/security.txt",
                NOTE,
            )
        )
    if ip:
        found.append(
            Contact(
                "abuse@isp.example.net",
                "rdap_abuse",
                f"https://rdap.registry.example.net/ip/{ip} entity ISP-ABUSE",
                NOTE,
            )
        )
    if domain:
        found.extend(role_mailboxes(domain))
    unique, seen = [], set()
    for contact in found:
        if contact.email not in seen:
            seen.add(contact.email)
            unique.append(contact)
    return unique
