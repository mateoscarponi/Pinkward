"""The two texts an organization publishes: ``security.txt`` (RFC 9116) and its policy (R29.1).

They are only text to copy. Nothing is published, signed or sent from here.
"""

from __future__ import annotations

from datetime import datetime, timedelta

# Half a year: long enough to forget nothing, short enough that an abandoned file expires.
VALID_FOR = timedelta(days=180)


def contact_uri(contact: str) -> str:
    return contact if contact.startswith("https://") else f"mailto:{contact}"


def security_txt(policy, host: str, *, now: datetime) -> str:
    expires = (now + VALID_FOR).replace(hour=0, minute=0, second=0, microsecond=0)
    lines = [
        f"Contact: {contact_uri(policy.contact)}",
        f"Expires: {expires:%Y-%m-%dT%H:%M:%SZ}",
        "Preferred-Languages: en",
        f"Canonical: https://{host}/.well-known/security.txt",
    ]
    if policy.policy_url:
        lines.append(f"Policy: {policy.policy_url}")
    return "\n".join(lines) + "\n"


def policy_text(policy, name: str, hosts: list[str]) -> str:
    systems = "\n".join(f"- {host}" for host in hosts) or "- (add your proven systems first)"
    promise = (
        "If you act in good faith and follow this policy, we will not take legal action against "
        "you or ask others to. We cannot speak for other companies: if a system belongs to one of "
        "our providers, their rules apply."
        if policy.may_test
        else "Please do not test our systems without asking us first. We do welcome reports of "
        "what you came across."
    )
    return f"""How to report a security problem to {name}

Where to write
{policy.contact}

What to include
What you found, where, and the steps to see it. You do not have to say who you are.

What we will do
- We will tell you that we received it within {policy.answer_days} working days.
- We will tell you whether we could confirm it, and when it is fixed.
- We will not share your name without your permission.

Systems this policy is about
{systems}

What we ask of you
- Do not read, change or delete other people's data. Stop as soon as you can show the problem.
- Do not overload the service, and do not try to trick our people or enter our offices.
- Give us a reasonable time to fix it before you tell anyone else.

{promise}
"""
