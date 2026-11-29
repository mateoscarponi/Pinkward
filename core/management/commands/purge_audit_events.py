from django.conf import settings
from django.core.management.base import BaseCommand

from core.audit import purge_expired


class Command(BaseCommand):
    help = (
        "Delete audit events older than the retention period (data minimisation). "
        "A scheduled job runs the same purge daily; 0 days keeps every event."
    )

    def add_arguments(self, parser):
        parser.add_argument("--days", type=int, default=settings.AUDIT_RETENTION_DAYS)

    def handle(self, *args, **options):
        days = options["days"]
        if days <= 0:
            self.stdout.write("Retention is disabled (0 days): every audit event is kept.")
            return
        deleted = purge_expired(days)
        self.stdout.write(f"Deleted {deleted} audit events older than {days} days.")
