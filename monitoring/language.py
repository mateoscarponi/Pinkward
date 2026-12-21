"""Each change in plain language, and the first thing to do about it."""

from __future__ import annotations

SOURCES = {
    "seed": "your domain",
    "ct": "certificate logs",
    "dns_mx": "your MX records",
    "dns_ns": "your NS records",
    "dns_txt": "your SPF policy",
    "dns_cname": "an alias",
}


def _list(values) -> str:
    values = list(values or [])
    return ", ".join(values) if values else "nothing"


def check_name(check_id: str) -> str:
    from posture.checks import CHECKS

    check = CHECKS.get(check_id)
    if check is None:
        return check_id
    return check.title.split(":")[0]


def _found_in(change) -> str:
    sources = [SOURCES[s] for s in change.before or [] if s in SOURCES]
    return f" in {' and '.join(sorted(set(sources)))}" if sources else ""


def describe(change) -> str:
    kind = change.kind
    if kind == "host_added":
        where = f" It points to {_list(change.after)}." if change.after else ""
        if not change.in_scope:
            return (
                f"New name{_found_in(change)}, outside your verified scopes: it is not checked or "
                f"tested.{where}"
            )
        return f"New host name, first seen{_found_in(change)}.{where}"
    if kind == "host_removed":
        return "No longer found in certificate logs or DNS."
    if kind == "dns_changed":
        text = f"Now points to {_list(change.after)} (was {_list(change.before)})."
        if change.outside:
            text += f" {_list(change.outside)} is outside your verified scopes."
        return text
    if kind == "name_servers_changed":
        return f"Name servers changed from {_list(change.before)} to {_list(change.after)}."
    if kind == "mail_servers_changed":
        if not change.before:
            return f"Now receives mail at {_list(change.after)}."
        return f"Mail now goes to {_list(change.after)} (was {_list(change.before)})."
    if kind == "issuer_added":
        return (
            "A company that had never issued a certificate for these names just did: "
            f"{_list(change.after)}."
        )
    if kind == "mail_servers_removed":
        return f"No longer lists a mail server (was {_list(change.before)})."
    if kind == "certificate_expiring":
        if change.days is not None and change.days < 0:
            return f"The certificate expired on {change.date}."
        if change.days == 0:
            return f"The certificate expires today ({change.date})."
        days = "1 day" if change.days == 1 else f"{change.days} days"
        return f"The certificate expires on {change.date}, in {days}."
    if kind == "certificate_renewed":
        return f"The certificate was renewed: valid until {change.date}."
    if kind == "check_regressed":
        summary = f": {change.summary}" if change.summary else "."
        return f"{check_name(change.check)} got worse{summary}"
    if kind == "check_fixed":
        return f"{check_name(change.check)} passes again."
    return ""


def _suggestion(name: str) -> str:
    labels = name.split(".")
    return ".".join(labels[-2:]) if len(labels) > 2 else name


def first_fix(change) -> str:
    kind = change.kind
    if kind == "host_added":
        if not change.in_scope:
            return (
                f"If it is yours, verify {_suggestion(change.subject)} so it can be checked and "
                "tested. If it belongs to a provider, there is nothing to do."
            )
        return (
            "Confirm that you know this host and that it should be public. If not, delete its "
            "DNS records."
        )
    if kind == "host_removed":
        return "Nothing to do if you retired it. Delete any alias that still points to it."
    if kind == "dns_changed":
        if change.outside:
            return (
                "Confirm that you made this change, then verify the new address block so this "
                "host can be tested again."
            )
        return "Confirm that you made this change."
    if kind == "name_servers_changed":
        return (
            "Confirm with your DNS provider and registrar that you made this change. If you did "
            "not, restore the previous name servers now."
        )
    if kind == "mail_servers_changed":
        if not change.before:
            return "Confirm that this domain should receive mail."
        return (
            "Confirm that you moved your mail. If you did not, restore the previous MX records now."
        )
    if kind == "issuer_added":
        return (
            "Ask whoever runs your site or mail whether they requested it. A move to a new "
            "provider usually explains it. If nobody did, ask that company to revoke it."
        )
    if kind == "mail_servers_removed":
        return (
            "If the domain should not receive mail, publish a null MX record (RFC 7505); "
            "otherwise restore the MX records."
        )
    if kind == "certificate_expiring":
        return f"Renew it before {change.date}, and automate renewal (for example with ACME)."
    if kind == "check_regressed":
        return change.fix or "Run the posture checks to see what to fix."
    return "Nothing to do."
