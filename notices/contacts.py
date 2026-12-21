"""Find the authoritative contact for an exposed system (decision D5.1).

Only three channels are used: the owner's ``security.txt`` (RFC 9116), the RDAP ``abuse``
role of the IP block found through the IANA bootstrap (RFC 9083 and RFC 9224), and, as a
clearly labelled fallback, the RFC 2142 role mailboxes. Contacts are never scraped from pages.

A takedown request about a look-alike domain (ADR 0010) goes to the registrar and the hosting
provider, found in RDAP only: the look-alike itself is never asked for a contact.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import UTC, datetime

import requests
from django.conf import settings
from django.core.cache import cache
from django.core.validators import validate_email

from core import netsafe

BOOTSTRAP_URLS = {
    4: "https://data.iana.org/rdap/ipv4.json",
    6: "https://data.iana.org/rdap/ipv6.json",
    "dns": "https://data.iana.org/rdap/dns.json",
}
_EMAIL = re.compile(r"^mailto:(?P<email>[^?\s]+)", re.IGNORECASE)


@dataclass(frozen=True)
class Contact:
    email: str
    source: str  # matches Notice.ContactSource values
    detail: str
    note: str = ""


def _valid_email(value: str) -> bool:
    try:
        validate_email(value)
    except Exception:
        return False
    return True


# --- security.txt ----------------------------------------------------------------------------


def parse_security_txt(text: str, *, now: datetime | None = None) -> tuple[list[str], bool]:
    """Return the mailto contacts and whether the file has expired."""
    now = now or datetime.now(UTC)
    emails, expired = [], False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        field, _, value = line.partition(":")
        field, value = field.strip().lower(), value.strip()
        if field == "contact":
            match = _EMAIL.match(value)
            if match and _valid_email(match["email"]):
                emails.append(match["email"].lower())
        elif field == "expires":
            try:
                expires = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                continue
            expired = expires.tzinfo is not None and expires < now
    return list(dict.fromkeys(emails)), expired


def security_txt_contacts(hostname: str) -> list[Contact]:
    try:
        result = netsafe.https_get(hostname, "/.well-known/security.txt", max_bytes=32_768)
    except (netsafe.FetchError, netsafe.UnsafeDestinationError):
        return []
    if result.status != 200:
        return []
    emails, expired = parse_security_txt(result.body.decode("utf-8", errors="replace"))
    note = "The file has expired; the contact may be outdated." if expired else ""
    url = f"https://{hostname}/.well-known/security.txt"
    return [Contact(email, "security_txt", url, note) for email in emails]


# --- RDAP ------------------------------------------------------------------------------------


def _get_json(url: str) -> dict:
    response = requests.get(
        url,
        headers={"User-Agent": settings.OUTBOUND_USER_AGENT, "Accept": "application/rdap+json"},
        timeout=(5, 15),
    )
    response.raise_for_status()
    if not response.url.startswith("https://"):
        raise requests.RequestException("RDAP redirected to a non-HTTPS URL")
    return response.json()


def rdap_base_url(ip: str, *, fetch=_get_json) -> str | None:
    """Longest-prefix match of *ip* in the IANA bootstrap registry (RFC 9224)."""
    address = ipaddress.ip_address(ip)
    cache_key = f"rdap-bootstrap-v{address.version}"
    registry = cache.get(cache_key)
    if registry is None:
        registry = fetch(BOOTSTRAP_URLS[address.version])
        cache.set(cache_key, registry, timeout=24 * 60 * 60)
    best, best_len = None, -1
    for prefixes, urls in registry.get("services", []):
        https = [url for url in urls if url.startswith("https://")]
        for prefix in prefixes:
            network = ipaddress.ip_network(prefix, strict=False)
            if address in network and network.prefixlen > best_len and https:
                best, best_len = https[0], network.prefixlen
    return best


def _entity_emails(entity: dict, wanted_role: str) -> list[tuple[str, str]]:
    found = []
    if wanted_role in [role.lower() for role in entity.get("roles", [])]:
        vcard = entity.get("vcardArray") or []
        properties = vcard[1] if len(vcard) == 2 and isinstance(vcard[1], list) else []
        for prop in properties:
            if isinstance(prop, list) and len(prop) == 4 and prop[0] == "email":
                found.append((str(prop[3]).strip().lower(), str(entity.get("handle", ""))))
    for child in entity.get("entities", []) or []:
        if isinstance(child, dict):
            found.extend(_entity_emails(child, wanted_role))
    return found


def _abuse_contacts(record: dict, where: str, note: str = "") -> list[Contact]:
    found = []
    for entity in record.get("entities", []) or []:
        if isinstance(entity, dict):
            found.extend(_entity_emails(entity, "abuse"))
    contacts, seen = [], set()
    for email, handle in found:
        if email not in seen and _valid_email(email):
            seen.add(email)
            detail = f"{where} entity {handle}".strip()
            contacts.append(Contact(email, "rdap_abuse", detail[:255], note))
    return contacts


def rdap_abuse_contacts(ip: str, *, fetch=_get_json, note: str = "") -> list[Contact]:
    try:
        base = rdap_base_url(ip, fetch=fetch)
        if base is None:
            return []
        record = fetch(f"{base.rstrip('/')}/ip/{ipaddress.ip_address(ip)}")
    except (requests.RequestException, ValueError):
        return []
    return _abuse_contacts(record, base, note)


def rdap_domain_base_url(domain: str, *, fetch=_get_json) -> str | None:
    """The RDAP server of the domain's top-level domain, from the IANA bootstrap (RFC 9224)."""
    registry = cache.get("rdap-bootstrap-dns")
    if registry is None:
        registry = fetch(BOOTSTRAP_URLS["dns"])
        cache.set("rdap-bootstrap-dns", registry, timeout=24 * 60 * 60)
    labels = domain.lower().rstrip(".").split(".")
    best, best_len = None, 0
    for entries, urls in registry.get("services", []):
        https = [url for url in urls if url.startswith("https://")]
        for entry in entries:
            parts = str(entry).lower().split(".")
            if https and len(parts) > best_len and labels[-len(parts) :] == parts:
                best, best_len = https[0], len(parts)
    return best


def domain_dates(domain: str, *, fetch=_get_json) -> dict | None:
    """When the registration of ``domain`` started and ends, and its state, as its registry says.

    Only registered names have a record, so a subdomain asks for its parent next. None when the
    registry offers no public answer, as many country domains do.
    """
    base = rdap_domain_base_url(domain, fetch=fetch)
    name = domain
    while base and "." in name:
        try:
            record = fetch(f"{base.rstrip('/')}/domain/{name}")
        except requests.HTTPError as exc:
            if exc.response is None or exc.response.status_code != 404:
                raise
            name = name.partition(".")[2]
            continue
        states = record.get("status") or []
        dates = {"domain": name, "statuses": [str(state).lower()[:60] for state in states[:20]]}
        for event in record.get("events", []):
            action, when = event.get("eventAction"), str(event.get("eventDate", ""))
            if action in ("registration", "expiration"):
                parsed = datetime.fromisoformat(when.replace("Z", "+00:00"))
                dates[action] = parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        return dates
    return None


def rdap_domain_abuse_contacts(domain: str, *, fetch=_get_json, note: str = "") -> list[Contact]:
    """The registrar's abuse contact, which ICANN requires for every generic top-level domain."""
    try:
        base = rdap_domain_base_url(domain, fetch=fetch)
        if base is None:
            return []
        record = fetch(f"{base.rstrip('/')}/domain/{domain}")
    except (requests.RequestException, ValueError, TypeError):
        return []
    return _abuse_contacts(record, f"{base.rstrip('/')}/domain/{domain}", note)


def takedown_contacts(domain: str, addresses=(), *, fetch=_get_json) -> list[Contact]:
    """Who can take a look-alike domain down: its registrar, then the provider hosting its first
    address. Only RDAP servers are asked; never the look-alike's own web or mail servers."""
    contacts = rdap_domain_abuse_contacts(
        domain, fetch=fetch, note="The registrar can suspend the domain."
    )
    if addresses:
        contacts += rdap_abuse_contacts(
            addresses[0], fetch=fetch, note="The hosting provider can take the site down."
        )
    unique, seen = [], set()
    for contact in contacts:
        if contact.email not in seen:
            seen.add(contact.email)
            unique.append(contact)
    return unique


# --- RFC 2142 fallback -------------------------------------------------------------------------


def role_mailboxes(domain: str) -> list[Contact]:
    note = "Standard role mailbox; not confirmed to exist."
    return [
        Contact(f"{name}@{domain}", "rfc2142", "RFC 2142", note)
        for name in ("security", "abuse")
        if _valid_email(f"{name}@{domain}")
    ]


def discover(*, ip: str = "", hostname: str = "") -> list[Contact]:
    contacts: list[Contact] = []
    domain = hostname.split(".", 1)[1] if hostname.count(".") >= 2 else hostname
    if hostname:
        contacts.extend(security_txt_contacts(hostname))
        if domain and domain != hostname:
            contacts.extend(security_txt_contacts(domain))
    if ip:
        contacts.extend(rdap_abuse_contacts(ip))
    if domain:
        contacts.extend(role_mailboxes(domain))
    unique, seen = [], set()
    for contact in contacts:
        if contact.email not in seen:
            seen.add(contact.email)
            unique.append(contact)
    return unique
