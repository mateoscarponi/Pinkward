"""Hide addresses and names before a draft's sources leave the platform (ADR 0013).

The organization's name becomes ``[ORGANIZATION]``; IP addresses ``[ADDRESS-n]``; its verified
domains and networks, its asset's names, the names in the change and any name under a verified
domain ``[NAME-n]``; email addresses ``[EMAIL-n]``. The same value always gets the same
placeholder, and the mapping stays on the platform to put the values back into the answer.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable

EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
DOMAIN = re.compile(
    r"(?<![\w.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![\w-])"
)
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w)(?!\.\d)")
IPV6 = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
PLACEHOLDER = re.compile(r"\[(?:ORGANIZATION|ADDRESS-\d+|NAME-\d+|EMAIL-\d+)\]")
MIN_NAME = 4
# The values of a change that name something: its subject, and what it was and became.
CHANGE_NAMES = ("subject", "before", "after", "outside")


class Redactor:
    def __init__(
        self,
        *,
        organization_name: str = "",
        names: Iterable[str] = (),
        domains: Iterable[str] = (),
    ):
        self.organization_name = (organization_name or "").strip()
        self.domains = sorted(
            {d.strip().lower().rstrip(".") for d in domains if d and d.strip()}, key=len
        )
        self.names = sorted(
            {n.strip() for n in names if n and len(n.strip()) >= MIN_NAME},
            key=len,
            reverse=True,
        )
        self.replacements: dict[str, str] = {}  # placeholder -> original value
        self._placeholders: dict[tuple[str, str], str] = {}
        self.count = 0

    # --- placeholders ----------------------------------------------------------------------

    def _placeholder(self, kind: str, value: str) -> str:
        key = (kind, _address_key(value) if kind == "ADDRESS" else value.lower())
        if key not in self._placeholders:
            if kind == "ORGANIZATION":
                placeholder = "[ORGANIZATION]"
            else:
                number = sum(1 for existing in self._placeholders if existing[0] == kind) + 1
                placeholder = f"[{kind}-{number}]"
            self._placeholders[key] = placeholder
            self.replacements[placeholder] = value
        self.count += 1
        return self._placeholders[key]

    def _under_verified(self, name: str) -> bool:
        name = name.lower().rstrip(".")
        return any(name == domain or name.endswith(f".{domain}") for domain in self.domains)

    # --- redaction -------------------------------------------------------------------------

    def _spans(self, text: str):
        """Every value to hide in ``text``, as (start, end, kind)."""
        for match in EMAIL.finditer(text):
            yield match.start(), match.end(), "EMAIL"
        if len(self.organization_name) >= MIN_NAME:
            pattern = rf"(?<!\w){re.escape(self.organization_name)}(?!\w)"
            for match in re.finditer(pattern, text, flags=re.IGNORECASE):
                yield match.start(), match.end(), "ORGANIZATION"
        for name in self.names:
            if _is_address(name) or "/" in name or " " in name:
                continue  # addresses and endpoints get their own placeholders
            pattern = rf"(?<![\w.-]){re.escape(name)}(?![\w-])"
            for match in re.finditer(pattern, text, flags=re.IGNORECASE):
                yield match.start(), match.end(), "NAME"
        for match in DOMAIN.finditer(text):
            if self._under_verified(match.group(0)):
                yield match.start(), match.end(), "NAME"
        for pattern in (IPV6, IPV4):
            for match in pattern.finditer(text):
                if _is_address(match.group(0)):
                    yield match.start(), match.end(), "ADDRESS"

    def redact(self, text: str) -> str:
        """``text`` with every value hidden, numbered in the order they appear."""
        if not text:
            return text
        kept, end = [], 0
        for start, stop, kind in sorted(self._spans(text), key=lambda s: (s[0], s[0] - s[1])):
            if start >= end:  # the longest of overlapping values wins (an email over its domain)
                kept.append((start, stop, kind))
                end = stop
        parts, position = [], 0
        for start, stop, kind in kept:
            parts += [text[position:start], self._placeholder(kind, text[start:stop])]
            position = stop
        parts.append(text[position:])
        return "".join(parts)


def _address_key(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value.lower()


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
    return True


def restore(text: str, replacements: dict[str, str]) -> str:
    """Put the hidden values back. Unknown placeholders stay as they are."""
    if not text or not replacements:
        return text
    return PLACEHOLDER.sub(lambda m: replacements.get(m.group(0), m.group(0)), text)


def restore_answer(answer: dict, replacements: dict[str, str]) -> dict:
    return {
        part: [{**item, "text": restore(item["text"], replacements)} for item in items]
        for part, items in answer.items()
    }


def for_finding(finding) -> Redactor:
    """A redactor that knows the finding's organization, its verified scopes and its names."""
    from scopes.models import Scope

    organization = finding.organization
    scopes = list(Scope.objects.filter(organization=organization).values_list("kind", "value"))
    asset = finding.asset
    names = [value for _, value in scopes]
    names += [asset.identifier, asset.hostname]
    change = finding.change or {}
    for key in CHANGE_NAMES:
        values = change.get(key)
        for value in values if isinstance(values, list) else [values]:
            if isinstance(value, str):
                names += [part.strip() for part in value.split(",")]
    return Redactor(
        organization_name=organization.name,
        names=[name for name in names if name],
        domains=[value for kind, value in scopes if kind == Scope.Kind.DOMAIN],
    )
