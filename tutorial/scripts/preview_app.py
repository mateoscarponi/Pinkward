"""The process ``preview_server.py`` starts: ``runlocal`` on a throwaway database, offline.

Two things make it different from ``manage.py runlocal``:

* nothing leaves this computer. Connections and name lookups are refused, except to this computer
  and to the documentation addresses of the training scenarios, which never answer. The daily jobs
  that read public lists fail quietly and the screens look the same on every computer;
* with ``--any-hour``, the rules of engagement of the training organizations allow tests now. Their
  signed window is 08:00 to 18:00 UTC; when it is closed, or closes in less than two hours, the
  window moves and the same person signs the new rules, with the application's own code. Without a
  new signature the rules would be refused as changed.

It refuses any database that ``preview_server.py`` did not make.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import sys
from datetime import UTC, datetime, time, timedelta
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[2]
DATABASE_NAME = "preview.sqlite3"
DOCUMENTATION = [
    ipaddress.ip_network(value)
    for value in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
]
HOURS_OPEN = 10


def allowed(host) -> bool:
    """This computer, or a documentation address."""
    if host in (None, "", "localhost", socket.gethostname()):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (
        address.is_loopback
        or address.is_unspecified
        or any(address in network for network in DOCUMENTATION)
    )


def go_offline() -> None:
    """Refuse every connection, datagram and name lookup that would leave this computer."""

    def guarded(real, host_of):
        def call(*args, **kwargs):
            host = host_of(args)
            if not allowed(host):
                raise OSError(f"The preview is offline: {host!r} was not contacted.")
            return real(*args, **kwargs)

        return call

    def address_host(args):
        return args[-1][0] if isinstance(args[-1], tuple) else None

    for name in ("connect", "connect_ex", "sendto"):
        setattr(socket.socket, name, guarded(getattr(socket.socket, name), address_host))
    for name in ("getaddrinfo", "gethostbyname", "gethostbyaddr"):
        setattr(socket, name, guarded(getattr(socket, name), lambda args: args[0]))


def pretend_lists_were_read() -> None:
    """Record a good reading of each public list. No fact about any flaw or breach is added."""
    from django.conf import settings
    from django.utils import timezone

    from leaks.models import BreachList
    from vulns.models import SyncRun

    for source in SyncRun.Source.values:
        SyncRun.objects.create(source=source, ok=True, detail="Pretended by the preview.")
    BreachList.objects.update_or_create(pk=1, defaults={"read_at": timezone.now(), "error": ""})
    # Its daily job would only write "The last try failed" on the page.
    settings.CELERY_BEAT_SCHEDULE.pop("refresh-breaches", None)


def open_training_window(now: datetime | None = None) -> int:
    """Sign the training rules again with a window that is open now. Returns how many changed."""
    from validation.models import TestingPolicy

    now = (now or datetime.now(UTC)).astimezone(UTC)
    changed = 0
    policies = TestingPolicy.objects.filter(
        scope__organization__is_training=True, signed_by__isnull=False, window_start__isnull=False
    )
    for policy in policies.select_related("scope", "signed_by", "level3_approved_by"):
        if policy.in_window(now) and policy.in_window(now + timedelta(hours=2)):
            continue
        before = f"{policy.window_start:%H:%M} to {policy.window_end:%H:%M} UTC"
        first = (now.hour - 1) % 24
        policy.window_start = time(first)
        policy.window_end = time((first + HOURS_OPEN) % 24)
        after = f"{policy.window_start:%H:%M} to {policy.window_end:%H:%M} UTC"
        policy.rules_of_engagement = policy.rules_of_engagement.replace(before, after)
        approver = policy.level3_approved_by if policy.level3_approved else None
        policy.sign(policy.signed_by)
        if approver:
            policy.approve_level3(approver)
        policy.save()
        changed += 1
    return changed


def main(argv: list[str]) -> int:
    any_hour = "--any-hour" in argv
    address = next(value for value in argv if not value.startswith("--"))
    sys.path.insert(0, str(REPOSITORY))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")

    import django
    from django.conf import settings
    from django.core.management import execute_from_command_line

    django.setup()
    if Path(settings.DATABASES["default"]["NAME"]).name != DATABASE_NAME:
        raise SystemExit("This only runs on the throwaway database of preview_server.py.")
    go_offline()
    from core import local_mode

    local_mode.prepare()
    pretend_lists_were_read()
    if any_hour:
        print(f"Training rules signed again for this hour: {open_training_window()}", flush=True)
    execute_from_command_line(["manage.py", "runlocal", address, "--noreload"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
