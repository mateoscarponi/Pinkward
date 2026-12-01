from django.core.management.base import BaseCommand, CommandError

from core.audit_chain import chain_for, chains, verify
from orgs.models import Organization


class Command(BaseCommand):
    help = (
        "Walk the audit log's hash chains (one per organization, one for the platform) and say "
        "where each breaks: an event changed, deleted or reordered (ADR 0008)."
    )

    def add_arguments(self, parser):
        parser.add_argument("--organization", help="Slug of one organization to check.")

    def handle(self, *args, **options):
        names = chains()
        if options["organization"]:
            organization = Organization.objects.filter(slug=options["organization"]).first()
            if organization is None:
                raise CommandError(f"No organization {options['organization']!r}.")
            names = [chain_for(organization.pk)]
        labels = {
            chain_for(pk): name for pk, name in Organization.objects.values_list("pk", "name")
        }
        broken = 0
        for chain in names:
            report = verify(chain)
            label = labels.get(chain, "platform" if chain == "platform" else f"{chain} (deleted)")
            line = f"{chain} - {label}: {report.summary}"
            if report.ok:
                self.stdout.write(self.style.SUCCESS(line))
            else:
                broken += 1
                self.stdout.write(self.style.ERROR(line))
        if not names:
            self.stdout.write("No audit events yet.")
        if broken:
            raise CommandError(f"{broken} of {len(names)} chain(s) broken.")
