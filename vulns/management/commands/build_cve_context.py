"""Maintainers only: rebuild the CVE records shipped with the platform from public sources."""

import json
from concurrent.futures import ThreadPoolExecutor

from django.conf import settings
from django.core.management.base import BaseCommand
from django.utils import timezone

from knowledge.products import get_products
from vulns import context
from vulns.sync import fetch_json


class Command(BaseCommand):
    help = "Rebuild vulns/data/cve_context.json for every exploited flaw of the catalogue."

    def handle(self, *args, **options):
        catalogue = get_products()
        cves = sorted(
            item["cveID"]
            for item in fetch_json(settings.KEV_FEED_URL)["vulnerabilities"]
            if catalogue.for_kev(item["vendorProject"], item["product"])
            or item["product"] == "Multiple Products"
        )
        records = {}
        with ThreadPoolExecutor(max_workers=6) as pool:
            fetched = list(pool.map(context.fetch_record, cves))
        for cve, record in zip(cves, fetched, strict=True):
            facts = context.extract(record) if record else None
            # Records that say nothing are left out: the daily sync will ask again.
            if facts and (facts["exploitation"] or facts["affected"]):
                records[cve] = facts
        lines = ",\n".join(
            f"{json.dumps(cve)}:{json.dumps(facts, separators=(',', ':'))}"
            for cve, facts in records.items()
        )
        today = timezone.now().date().isoformat()
        head = f'"source":"CISA Vulnrichment (CC0)","taken_on":"{today}"'
        context.SNAPSHOT.write_text(
            f'{{{head},"records":{{\n{lines}\n}}}}\n',
            encoding="utf-8",
            newline="\n",
        )
        self.stdout.write(f"{len(records)} of {len(cves)} records written.")
