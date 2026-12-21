"""Maintainers only: rebuild the support dates shipped with the platform."""

import json

from django.conf import settings
from django.core.management.base import BaseCommand
from django.utils import timezone

from vulns import support
from vulns.sync import fetch_json


class Command(BaseCommand):
    help = "Rebuild vulns/data/lifecycle.json from endoflife.date (MIT licence)."

    def handle(self, *args, **options):
        products = support.extract(fetch_json(settings.SUPPORT_DATES_URL))
        lines = [f'"{key}": {json.dumps(products[key])}' for key in sorted(products)]
        text = ",\n".join(lines)
        support.SNAPSHOT.write_text(
            f'{{"source": "https://endoflife.date (MIT)", "taken_on": "{timezone.now():%Y-%m-%d}", '
            f'"products": {{\n{text}\n}}}}\n',
            encoding="utf-8",
            newline="\n",
        )
        self.stdout.write(f"{len(products)} products")
