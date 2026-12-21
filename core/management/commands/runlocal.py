"""Run the platform on this computer without signing in (``LOCAL_MODE``, development only).

The first run creates the database, both local administrators and the two training scenarios.
"""

import os

from django.conf import settings
from django.core.management.base import CommandError
from django.core.management.commands.runserver import Command as RunserverCommand
from django.utils import autoreload

from core import local_mode

LOOPBACK_ADDRESSES = {"127.0.0.1", "::1", "localhost"}


class Command(RunserverCommand):
    help = "Run the platform on this computer without signing in (LOCAL_MODE, development only)."
    default_port = "8765"

    def run(self, **options):
        if not settings.LOCAL_MODE:
            raise CommandError("Set LOCAL_MODE=true in .env first (DJANGO_ENV=development only).")
        if self.addr not in LOOPBACK_ADDRESSES:
            raise CommandError("Local mode listens on this computer only, for example 127.0.0.1.")
        serving = not options["use_reloader"] or os.environ.get(autoreload.DJANGO_AUTORELOAD_ENV)
        # With the autoreloader, the outer process prepares the database once and the inner
        # process serves; without it, one process does both.
        if os.environ.get(autoreload.DJANGO_AUTORELOAD_ENV) != "true":
            local_mode.prepare(stdout=self.stdout)
        if serving:
            local_mode.start_schedule()
            local_mode.start_tutorial(stdout=self.stdout)
            local_mode.start_site(stdout=self.stdout)
        super().run(**options)
