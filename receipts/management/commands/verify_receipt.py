from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from receipts import check_receipt, services


class Command(BaseCommand):
    help = (
        "Check a receipt of a fixed problem with this platform's keys, or with a file of keys "
        "from another platform (ADR 0025). Nothing is sent anywhere."
    )

    def add_arguments(self, parser):
        parser.add_argument("file")
        parser.add_argument("--keys", help="A keys.json taken from the platform that signed it.")

    def handle(self, *args, **options):
        try:
            data = Path(options["file"]).read_bytes()
            if options["keys"]:
                keys = check_receipt.read_keys(Path(options["keys"]).read_bytes())
                said = check_receipt.check(data, keys)
            else:
                said = services.check(data)
        except (check_receipt.NotValid, OSError) as problem:
            raise CommandError(f"NOT VALID. {problem}") from None
        self.stdout.write(check_receipt.report(said))
