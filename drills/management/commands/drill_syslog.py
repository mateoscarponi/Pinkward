import asyncio

from django.conf import settings
from django.core.management.base import BaseCommand

from drills.syslog import serve


class Command(BaseCommand):
    help = "Receive syslog alerts (UDP and TCP) that confirm detection drills."

    def add_arguments(self, parser):
        parser.add_argument("--host", default=settings.DRILL_SYSLOG_HOST)
        parser.add_argument("--port", type=int, default=settings.DRILL_SYSLOG_PORT)

    def handle(self, *args, **options):
        async def main():
            await serve(options["host"], options["port"])
            self.stdout.write(
                f"Listening for drill alerts on {options['host']}:{options['port']} (UDP and TCP), "
                f"from {', '.join(settings.DRILL_SYSLOG_SOURCES) or 'nowhere'}."
            )
            await asyncio.Event().wait()

        asyncio.run(main())
