from django.core.management.base import BaseCommand

from core import signatures
from core.audit import record


class Command(BaseCommand):
    help = (
        "Show the platform's signing keys and encrypt them with the newest DJANGO_SECRET_KEY; "
        "with --new or --leaked, put a new key in use (ADR 0025)."
    )

    def add_arguments(self, parser):
        change = parser.add_mutually_exclusive_group()
        change.add_argument(
            "--new", action="store_true", help="New key. What the old one signed stays good."
        )
        change.add_argument(
            "--leaked",
            action="store_true",
            help="Someone else may have the key: new key, and nothing the old one signed is "
            "accepted. Tests stop until each set of rules is signed again.",
        )

    def handle(self, *args, **options):
        if options["new"] or options["leaked"]:
            key = signatures.replace_key(leaked=options["leaked"])
            record("platform.signing_key_changed", target=key, leaked=options["leaked"])
        lost = signatures.close_again()
        keys = signatures.published()
        for key in keys:
            self.stdout.write(f"{key['keyid']}  {key['state']}, made on {key['made_on']}")
        if not keys:
            self.stdout.write("No key yet: the first signature makes it.")
        if lost:
            self.stderr.write(
                f"{lost} key(s) cannot be opened. If DJANGO_SECRET_KEY changed, put the old one "
                "in DJANGO_SECRET_KEY_FALLBACKS and run this again."
            )
