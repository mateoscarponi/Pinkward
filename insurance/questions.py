"""What insurers and customers ask that nobody can see from outside (research R48, ADR 0027).

A closed list, in our own words and in the order the page shows it. Each answer is what a person
declares: the platform has no way to check it.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Asked:
    id: str
    text: str
    help: str


DECLARED = (
    Asked(
        "mfa-remote",
        "Does everyone need a second step to get in from outside, by VPN or remote access?",
        "A code from an app, a passkey or a security key, besides the password. Vendors count too.",
    ),
    Asked(
        "mfa-email",
        "Does everyone need a second step to open their work mail?",
        "Also from a phone, and also for shared mailboxes.",
    ),
    Asked(
        "backups-offline",
        "Is there a copy of your backups that nobody can delete from your network?",
        "A disk kept unplugged, or a cloud copy that cannot be changed or that uses other "
        "passwords.",
    ),
    Asked(
        "backups-tested",
        "Did you bring something back from a backup in the last twelve months, to see if it works?",
        "Files, or better a whole system. That the backup says it finished is not a test.",
    ),
    Asked(
        "edr",
        "Does every computer and server run protection that spots attacks, with someone who "
        "reads its warnings?",
        "Insurers call it EDR or MDR. Say in the note which one, and who reads the warnings.",
    ),
    Asked(
        "admin-accounts",
        "Do administrators use a separate account, only for that work and with a second step?",
        "Nobody should read mail or browse with an account that can change everything.",
    ),
    Asked(
        "mail-filter",
        "Does something check the links and files in incoming mail before people open them?",
        "Your mail service may already do it. Say in the note which one.",
    ),
    Asked(
        "incident-plan",
        "Is there a written plan for the day you are attacked?",
        "Who decides, whom to call and how to work without computers, on paper too.",
    ),
    Asked(
        "training",
        "Did everyone learn how to spot fake messages in the last twelve months?",
        "Also how to check a request for money or for new bank details by another channel.",
    ),
    Asked(
        "logs",
        "Do you keep the records of who signed in, for at least 90 days, where an intruder "
        "cannot delete them?",
        "Without them nobody can tell what was taken.",
    ),
)
BY_ID = {asked.id: asked for asked in DECLARED}
