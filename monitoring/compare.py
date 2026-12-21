"""Compare two photos of a surface and say, in plain language, what changed.

``compare(old, new)`` reads only the two photos, so any pair can be compared: consecutive photos
when monitoring opens findings, or last week's photo and today's on the dashboard.

What counts as a change:

* **host names** that appeared or disappeared under a domain that both photos observed (the first
  photo of a domain is its baseline, so verifying a domain never reports its whole surface as new);
* **DNS changes**: a name that now points elsewhere (the alias target when it has one, its
  addresses otherwise), and new mail (MX) or name (NS) servers for a verified domain;
* **certificates** from a company that had never issued one for that name;
* **certificates** that expire within 30 days of the newer photo, and those renewed since;
* **posture checks** that got worse (pass, then needs attention or fails) or were fixed.

A change is *important* when it opens a finding (``key``): a new name inside a verified scope, new
name or mail servers, a certificate from a new company or about to expire, or a check that got
worse. Names outside the verified scopes are reported as candidates and never open a finding.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from knowledge.changes import key_for

CERTIFICATE_WARNING_DAYS = 30
RANK = {"pass": 0, "warn": 1, "fail": 2}

# Display order: what needs a decision first.
ORDER = (
    "check_regressed",
    "certificate_expiring",
    "name_servers_changed",
    "mail_servers_changed",
    "issuer_added",
    "host_added",
    "dns_changed",
    "mail_servers_removed",
    "host_removed",
    "certificate_renewed",
    "check_fixed",
)
LABELS = {
    "check_regressed": "Got worse",
    "certificate_expiring": "Certificate",
    "name_servers_changed": "Name servers",
    "mail_servers_changed": "Mail servers",
    "mail_servers_removed": "Mail servers",
    "issuer_added": "New certificate company",
    "host_added": "New host",
    "dns_changed": "DNS change",
    "host_removed": "Gone",
    "certificate_renewed": "Renewed",
    "check_fixed": "Fixed",
}


@dataclass
class Change:
    kind: str
    subject: str
    in_scope: bool = True
    scope: int | None = None  # the verified scope the subject belongs to, for visibility
    key: str = ""  # the finding this change opens, if it is important
    check: str = ""
    before: Any = None
    after: Any = None
    summary: str = ""
    fix: str = ""
    date: str = ""  # certificate expiry, or the older photo's day
    days: int | None = None
    outside: list[str] = field(default_factory=list)  # new addresses outside verified scopes
    ongoing: bool = False  # a certificate already expiring in the older photo: a state, not news
    finding: Any = None  # filled by the caller when a finding exists

    @property
    def important(self) -> bool:
        return bool(self.key)

    @property
    def label(self) -> str:
        if self.kind == "host_added" and not self.in_scope:
            return "Candidate"
        return LABELS[self.kind]

    @property
    def tone(self) -> str:
        """Badge colour: fail (red), warn (amber), info (blue) or pass (green)."""
        if self.kind in ("check_fixed", "certificate_renewed"):
            return "pass"
        if self.kind == "check_regressed" or (
            self.kind == "certificate_expiring" and (self.days or 0) <= 14
        ):
            return "fail"
        if self.important:
            return "warn"
        return "info"

    @property
    def text(self) -> str:
        from . import language

        return language.describe(self)

    @property
    def first_fix(self) -> str:
        from . import language

        return language.first_fix(self)

    def as_dict(self) -> dict:
        return {
            "kind": self.kind,
            "subject": self.subject,
            "check": self.check,
            "before": self.before,
            "after": self.after,
            "date": self.date,
            "days": self.days,
            "text": self.text,
            "fix": self.first_fix,
        }


def _when(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value) if value else None
    except ValueError:
        return None


def _flatten(data: dict, seeds: set[str]) -> dict[str, tuple[str, dict]]:
    names: dict[str, tuple[str, dict]] = {}
    for seed in sorted(seeds):
        for name, entry in data["domains"][seed]["names"].items():
            names.setdefault(name, (seed, entry))
    return names


def _points_to(entry: dict) -> list[str]:
    return entry.get("cname") or sorted(entry.get("a", []) + entry.get("aaaa", []))


def _new_issuers(before: dict[str, list[str]], after: dict[str, list[str]]) -> list[str]:
    """Names with a certificate from a company never seen for them, as ``name (company)``.

    The first certificate of a name is only news when the company is new to the whole domain, and
    the first ones of a domain are the baseline.
    """
    known = {issuer for issuers in before.values() for issuer in issuers}
    if not known:
        return []
    return [
        f"{name} ({issuer})"
        for name, issuers in after.items()
        for issuer in issuers
        if issuer not in before.get(name, []) and (name in before or issuer not in known)
    ]


def _host_changes(old: dict, new: dict) -> list[Change]:
    changes = []
    old_domains, new_domains = old.get("domains", {}), new.get("domains", {})
    both = set(old_domains) & set(new_domains)
    everything_old = _flatten(old, set(old_domains))
    everything_new = _flatten(new, set(new_domains))
    old_names, new_names = _flatten(old, both), _flatten(new, both)

    for name, (seed, entry) in new_names.items():
        if name in everything_old:
            continue
        scope = new_domains[seed]["scope"]
        changes.append(
            Change(
                "host_added",
                name,
                in_scope=entry["in_scope"],
                scope=scope,
                key=key_for("new-host") if entry["in_scope"] else "",
                after=_points_to(entry),
                before=entry.get("sources", []),
            )
        )
    for name, (seed, entry) in old_names.items():
        if name not in everything_new:
            changes.append(
                Change(
                    "host_removed",
                    name,
                    in_scope=entry["in_scope"],
                    scope=new_domains[seed]["scope"],
                    before=_points_to(entry),
                )
            )
    for name, (seed, entry) in new_names.items():
        if name not in old_names:
            continue
        before = old_names[name][1]
        if not (before.get("resolved") and entry.get("resolved")):
            continue
        old_target, new_target = _points_to(before), _points_to(entry)
        if old_target == new_target or not (old_target or new_target):
            continue
        addresses = new_domains[seed].get("addresses", {})
        outside = [
            ip
            for ip in entry.get("a", []) + entry.get("aaaa", [])
            if ip not in before.get("a", []) + before.get("aaaa", [])
            and not addresses.get(ip, {}).get("in_scope", False)
        ]
        changes.append(
            Change(
                "dns_changed",
                name,
                in_scope=entry["in_scope"],
                scope=new_domains[seed]["scope"],
                before=old_target,
                after=new_target,
                outside=sorted(outside),
            )
        )

    for seed in sorted(both):
        before, after = old_domains[seed], new_domains[seed]
        scope = after["scope"]
        if before.get("ns") and after.get("ns") and before["ns"] != after["ns"]:
            changes.append(
                Change(
                    "name_servers_changed",
                    seed,
                    scope=scope,
                    key=key_for("name-servers-changed"),
                    before=before["ns"],
                    after=after["ns"],
                )
            )
        issued = _new_issuers(before.get("issuers", {}), after.get("issuers", {}))
        if issued:
            changes.append(
                Change(
                    "issuer_added",
                    seed,
                    scope=scope,
                    key=key_for("certificate-new-issuer"),
                    after=issued[:20],
                )
            )
        if after.get("mx") and before.get("mx", []) != after["mx"]:
            # Servers replaced or added open a finding. A domain that starts receiving mail is
            # reported too, but a first answer is no evidence that someone else redirected it.
            changes.append(
                Change(
                    "mail_servers_changed",
                    seed,
                    scope=scope,
                    key=key_for("mail-servers-changed") if before.get("mx") else "",
                    before=before.get("mx", []),
                    after=after["mx"],
                )
            )
        elif before.get("mx") and not after.get("mx"):
            changes.append(
                Change("mail_servers_removed", seed, scope=scope, before=before["mx"], after=[])
            )
    return changes


def _posture_changes(old: dict, new: dict, now: datetime | None) -> list[Change]:
    changes = []
    old_posture, new_posture = old.get("posture") or {}, new.get("posture") or {}
    old_hosts, new_hosts = old_posture.get("hosts", {}), new_posture.get("hosts", {})
    old_day = (_when(old_posture.get("checked_at", "")) or now or datetime.min).date().isoformat()

    for identifier, host in new_hosts.items():
        before_host = old_hosts.get(identifier)
        if before_host is None:
            continue  # first time checked: a baseline, not a change
        for check_id, entry in host["checks"].items():
            before = before_host["checks"].get(check_id)
            if not before:
                continue
            old_status, new_status = before.get("settled"), entry.get("settled")
            if old_status not in RANK or new_status not in RANK:
                continue
            if check_id == "tls" and entry.get("expiry_only"):
                continue  # an expiring certificate is reported as such
            if RANK[new_status] > RANK[old_status]:
                kind, key = "check_regressed", key_for("check-regressed", check_id)
            elif new_status == "pass" and old_status != "pass":
                kind, key = "check_fixed", ""
            else:
                continue
            changes.append(
                Change(
                    kind,
                    identifier,
                    scope=host.get("scope"),
                    key=key,
                    check=check_id,
                    before=old_status,
                    after=new_status,
                    summary=entry.get("summary", "") or before.get("summary", ""),
                    fix=entry.get("fix", ""),
                    date=old_day,
                )
            )

    reference = now or _when(new.get("taken_at", ""))
    old_reference = _when(old.get("taken_at", "")) or reference
    if reference is None:
        return changes
    window = timedelta(days=CERTIFICATE_WARNING_DAYS)
    old_certificates = old_posture.get("certificates", {})
    for identifier, value in new_posture.get("certificates", {}).items():
        expires = _when(value)
        if expires is None or identifier not in new_hosts:
            continue
        scope = new_hosts[identifier].get("scope")
        previous = _when(old_certificates.get(identifier, ""))
        if expires <= reference + window:
            changes.append(
                Change(
                    "certificate_expiring",
                    identifier,
                    scope=scope,
                    key=key_for("certificate-expiring"),
                    after=value,
                    date=expires.date().isoformat(),
                    days=(expires.date() - reference.date()).days,  # calendar days, like the date
                    ongoing=previous is not None and previous <= old_reference + window,
                )
            )
            continue
        if previous and previous <= old_reference + window and expires > previous:
            changes.append(
                Change(
                    "certificate_renewed",
                    identifier,
                    scope=scope,
                    before=old_certificates[identifier],
                    after=value,
                    date=expires.date().isoformat(),
                )
            )
    return changes


def compare(old: dict | None, new: dict, *, now: datetime | None = None) -> list[Change]:
    """Everything that changed from photo ``old`` to photo ``new``, most pressing first.

    Without an older photo, the newer one is the baseline: only certificates about to expire,
    which are a state rather than a change, are reported.
    """
    old = old or {}
    changes = _host_changes(old, new) + _posture_changes(old, new, now)
    return sort(changes)


def news(changes: list[Change]) -> list[Change]:
    """Changes that are new since the older photo: what a photo or a run counts."""
    return [change for change in changes if not change.ongoing]


def sort(changes: list[Change]) -> list[Change]:
    order = {kind: index for index, kind in enumerate(ORDER)}
    return sorted(
        changes,
        key=lambda c: (
            order[c.kind],
            not c.in_scope,
            c.days if c.days is not None else 0,
            c.subject,
            c.check,
        ),
    )


def certificate_days(data: dict, identifier: str, *, now: datetime) -> int | None:
    """Days until the certificate of ``identifier`` expires, from the photo ``data``."""
    expires = _when(((data.get("posture") or {}).get("certificates") or {}).get(identifier, ""))
    return None if expires is None else (expires.date() - now.date()).days
