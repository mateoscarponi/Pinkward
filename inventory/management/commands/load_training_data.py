from datetime import timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone
from django.utils.text import slugify

from inventory.importers import parse_shadowserver
from inventory.services import run_import
from orgs.models import Membership, Organization
from scopes.models import OwnershipProof, Scope

TRAINING_NETWORKS = ("192.0.2.0/24", "198.51.100.0/24")
SNAPSHOTS = ("day-1-shadowserver.csv", "day-2-shadowserver.csv")


class Command(BaseCommand):
    help = "Load a training scenario that uses only RFC 5737 documentation address ranges."

    def add_arguments(self, parser):
        parser.add_argument(
            "--username", required=True, help="Existing user to make administrator."
        )
        parser.add_argument("--name", default="Riverside Water Utility (training)")

    def handle(self, *args, **options):
        if not settings.ALLOW_DOCUMENTATION_RANGES:
            raise CommandError(
                "Training data needs ALLOW_DOCUMENTATION_RANGES (never in production)."
            )
        user = get_user_model().objects.filter(username=options["username"]).first()
        if user is None:
            raise CommandError(f"User {options['username']!r} does not exist.")

        organization, _ = Organization.objects.get_or_create(
            slug=slugify(options["name"])[:80],
            defaults={
                "name": options["name"],
                "kind": Organization.Kind.OPERATOR,
                "sector": Organization.Sector.WATER,
            },
        )
        Membership.objects.get_or_create(
            user=user, organization=organization, defaults={"role": Membership.Role.ADMIN}
        )
        now = timezone.now()
        for network in TRAINING_NETWORKS:
            scope, _ = Scope.objects.get_or_create(
                organization=organization,
                kind=Scope.Kind.CIDR,
                value=network,
                defaults={"label": "Training network (documentation range)", "created_by": user},
            )
            if not scope.is_active:
                OwnershipProof.objects.create(
                    scope=scope,
                    method=OwnershipProof.Method.ATTESTATION,
                    status=OwnershipProof.Status.VERIFIED,
                    requested_by=user,
                    justification=(
                        "Training data: RFC 5737 documentation range, not a real network."
                    ),
                    challenge_expires_at=now,
                    verified_at=now,
                    valid_until=now + timedelta(days=365),
                )
                scope.refresh_verification()

        for filename in SNAPSHOTS:
            path = settings.BASE_DIR / "examples" / "training" / filename
            with path.open(encoding="utf-8", newline="") as handle:
                batch = run_import(
                    organization,
                    parse_shadowserver(handle),
                    source="shadowserver",
                    uploaded_by=user,
                    filename=filename,
                    complete_snapshot=True,
                )
            self.stdout.write(
                f"{filename}: kept {batch.rows_accepted}, discarded {batch.rows_out_of_scope} "
                f"outside scope, {batch.rows_invalid} invalid; opened {batch.findings_opened}, "
                f"resolved {batch.findings_resolved}."
            )
        self.stdout.write(
            self.style.SUCCESS(f"Training organization ready: /orgs/{organization.slug}/")
        )
