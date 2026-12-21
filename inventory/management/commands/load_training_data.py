"""Training scenarios on documentation address ranges (RFC 5737) and example.com only.

* ``logistics`` (default): Saltmarsh Logistics, the fictional company of the project site. Its
  verified scopes, discovered names and six exposed services match the landing's demo, so what a
  developer sees locally is what the page shows.
* ``water``: Riverside Water Utility, two Shadowserver-style snapshots of industrial devices.
"""

from datetime import date, time, timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone
from django.utils.text import slugify

from assistant.training import enable as enable_assistant
from inventory.importers import Row, parse_shadowserver
from inventory.models import Asset, DiscoveryRun
from inventory.services import run_import
from orgs.models import Membership, Organization
from remediation import services as remediation
from scopes.models import OwnershipProof, Scope
from vulns.models import KevEntry
from vulns.sync import link_products

TRAINING_NETWORKS = ("192.0.2.0/24", "198.51.100.0/24")
SNAPSHOTS = ("day-1-shadowserver.csv", "day-2-shadowserver.csv")
DEFAULT_NAMES = {
    "logistics": "Saltmarsh Logistics (training)",
    "water": "Riverside Water Utility (training)",
}

# The landing page's demo: same addresses, names and services.
LOGISTICS_NAMES = (
    (Asset.Kind.DOMAIN, "example.com", "seed", {"mx": ["mx.example.com"]}),
    (Asset.Kind.EMAIL_DOMAIN, "example.com", "dns_mx", {"mx": ["mx.example.com"]}),
    (Asset.Kind.HOSTNAME, "www.example.com", "ct", {"a": ["198.51.100.7"]}),
    (Asset.Kind.HOSTNAME, "vpn.example.com", "ct", {"a": ["192.0.2.10"]}),
    (Asset.Kind.HOSTNAME, "mx.example.com", "dns_mx", {"a": ["192.0.2.25"]}),
    (Asset.Kind.HOSTNAME, "shop.example.com", "ct", {"a": ["198.51.100.7"]}),
    (Asset.Kind.HOSTNAME, "files.example.com", "ct", {"a": ["198.51.100.8"]}),
)
LOGISTICS_SERVICES = (
    Row(
        ip="192.0.2.10",
        port=443,
        protocol="ssl-vpn",
        vendor="Fortinet",
        product="FortiGate SSL VPN",
        hostname="vpn.example.com",
    ),
    Row(ip="192.0.2.21", port=6379, protocol="redis", product="Redis"),
    Row(ip="192.0.2.30", port=3389, protocol="rdp", product="Remote Desktop"),
    Row(
        ip="198.51.100.7",
        port=443,
        protocol="directory-listing",
        hostname="shop.example.com",
        banner="Published .git folder",
    ),
    Row(ip="192.0.2.25", port=110, protocol="pop3", hostname="mx.example.com"),
    Row(
        ip="198.51.100.8",
        port=443,
        protocol="directory-listing",
        hostname="files.example.com",
        banner="Index of /",
    ),
)
# The landing page's demo runs its tests at 14:02 UTC with the window open: the signed window
# below contains that time, and the text says only what the policy enforces.
WINDOW = (time(8, 0), time(18, 0))
# Enough for the recorded check of the office network (8 addresses, 34 ports each) in one minute.
TRAINING_PROBES_PER_MINUTE = 300
RULES = (
    "Tests of the office network at level 2, every day from 08:00 to 18:00 UTC, while the IT lead "
    "is on call and can press the emergency stop. Training scenario on documentation addresses."
)


class Command(BaseCommand):
    help = "Load a training scenario that uses only RFC 5737 documentation address ranges."

    def add_arguments(self, parser):
        parser.add_argument(
            "--username", required=True, help="Existing user to make administrator."
        )
        parser.add_argument("--scenario", choices=sorted(DEFAULT_NAMES), default="logistics")
        parser.add_argument("--name", default="")
        parser.add_argument(
            "--history",
            action="store_true",
            help=(
                "Add recorded history: twelve weeks of Security scores and, for logistics, a "
                "week of surface monitoring, the look-alike domains it found and the other "
                "recorded checks."
            ),
        )

    def handle(self, *args, **options):
        if not settings.ALLOW_DOCUMENTATION_RANGES:
            raise CommandError(
                "Training data needs ALLOW_DOCUMENTATION_RANGES (never in production)."
            )
        user = get_user_model().objects.filter(username=options["username"]).first()
        if user is None:
            raise CommandError(f"User {options['username']!r} does not exist.")
        scenario = options["scenario"]
        name = options["name"] or DEFAULT_NAMES[scenario]
        sector = (
            Organization.Sector.TRANSPORTATION
            if scenario == "logistics"
            else Organization.Sector.WATER
        )
        organization, _ = Organization.objects.get_or_create(
            slug=slugify(name)[:80],
            defaults={"name": name, "kind": Organization.Kind.OPERATOR, "sector": sector},
        )
        if not organization.is_training:
            # Its discovery and posture checks answer from recordings (inventory/training.py).
            organization.is_training = True
            organization.save(update_fields=["is_training"])
        Membership.objects.get_or_create(
            user=user, organization=organization, defaults={"role": Membership.Role.ADMIN}
        )
        if scenario == "logistics":
            self._logistics(organization, user)
            if options["history"]:
                from api.training import record_training_pass
                from assistant.training import record_training_drafts
                from brandaudit.training import record_training_answers
                from callbacks.training import record_training_callbacks
                from cloud.training import record_training_check as record_training_cloud
                from disclosure.training import record_training_disclosure
                from dmarc.training import record_training_reports
                from insurance.training import record_training_declarations
                from integrations.training import record_training_integrations
                from intel.training import record_training_tripwires
                from leaks.training import record_training_leaks
                from lookalikes.training import record_training_check
                from monitoring.training import record_training_history
                from networks.training import record_training_search
                from packages.training import record_training_packages
                from pages.training import record_training_pages
                from programs.training import record_training_program
                from receipts.training import record_training_receipt
                from reposecrets.training import record_training_secrets
                from validation.training import record_training_sweep
                from vendors.training import record_training_vendors

                if record_training_history(organization, user):
                    self.stdout.write("Surface monitoring: last week's photo and today's.")
                if record_training_check(organization, user):
                    self.stdout.write(
                        "Look-alike domains: a recorded check of the certificate logs."
                    )
                if record_training_answers(organization, user):
                    self.stdout.write("What AI assistants say: two answers, already read.")
                if record_training_leaks(organization, user):
                    self.stdout.write("Leaked passwords: two public breaches, made-up counts.")
                if record_training_secrets(organization, user):
                    self.stdout.write("Keys left in code: one report of a repository.")
                if record_training_disclosure(organization, user):
                    self.stdout.write("Reports from outside: two reports and what is promised.")
                if record_training_declarations(organization, user):
                    self.stdout.write("Insurance questions: six answers a person gave.")
                if record_training_packages(organization, user):
                    self.stdout.write("Package names: two dependency files, already read.")
                if record_training_pages(organization, user):
                    self.stdout.write("Your web pages: two pages, read twice a week apart.")
                if record_training_tripwires(organization, user):
                    self.stdout.write("Tripwires: one that robots touch and one that matters.")
                if record_training_callbacks(organization, user):
                    self.stdout.write("Call back to check: a rule and seven drills by hand.")
                if record_training_search(organization, user):
                    self.stdout.write("Find my networks: recorded registry and routing records.")
                if record_training_sweep(organization):
                    self.stdout.write("Check of the office network: a recorded first slice.")
                if record_training_reports(organization, user):
                    self.stdout.write("Mail in your name: 14 days of DMARC reports.")
                if record_training_drafts(organization, user):
                    self.stdout.write("Remediation assistant: two drafts from the knowledge base.")
                if record_training_cloud(organization, user):
                    self.stdout.write("Cloud accounts: a recorded AWS account and its first check.")
                if record_training_vendors(organization, user):
                    self.stdout.write("Vendor access: four vendors and how each one gets in.")
                if record_training_integrations(organization, user):
                    self.stdout.write(
                        "Tickets and chat: a recorded GitHub repository and Slack channel."
                    )
                if record_training_receipt(organization, user):
                    self.stdout.write("Receipts of fixes: one, of a service already closed.")
                if record_training_program(organization, user):
                    self.stdout.write("Help programs: one, which this organization joined.")
                if record_training_pass(organization, user):
                    self.stdout.write("Programs: one pass, already ended.")
        else:
            self._water(organization, user)
        if options["history"]:
            from consulting.training import record_training_scores

            if record_training_scores(organization):
                self.stdout.write("Security score: one recorded score a week for twelve weeks.")
        # The assistant is on with the built-in provider: nothing leaves the computer.
        enable_assistant(organization)
        self.stdout.write(
            self.style.SUCCESS(f"Training organization ready: /orgs/{organization.slug}/")
        )

    # --- helpers -------------------------------------------------------------------------------

    def _verified(self, organization, user, kind, value) -> Scope:
        now = timezone.now()
        scope, _ = Scope.objects.get_or_create(
            organization=organization,
            kind=kind,
            value=value,
            defaults={"label": "Training scope (documentation range)", "created_by": user},
        )
        if not scope.is_active:
            OwnershipProof.objects.create(
                scope=scope,
                method=OwnershipProof.Method.ATTESTATION,
                status=OwnershipProof.Status.VERIFIED,
                requested_by=user,
                justification="Training data: documentation range or example domain, not real.",
                challenge_expires_at=now,
                verified_at=now,
                valid_until=now + timedelta(days=365),
            )
            scope.refresh_verification()
        return scope

    def _water(self, organization, user):
        for network in TRAINING_NETWORKS:
            self._verified(organization, user, Scope.Kind.CIDR, network)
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

    def _logistics(self, organization, user):
        from validation.models import Level, TestingPolicy

        now = timezone.now()
        with transaction.atomic():
            # The real catalog entry for the demo's VPN flaw (CISA KEV), in case the daily sync has
            # not run yet on this instance. The sync overwrites it with the same facts.
            KevEntry.objects.get_or_create(
                cve_id="CVE-2024-21762",
                defaults={
                    "vendor_project": "Fortinet",
                    "product": "FortiOS",
                    "vulnerability_name": "Fortinet FortiOS Out-of-Bound Write Vulnerability",
                    "date_added": date(2024, 2, 9),
                    "due_date": date(2024, 2, 16),
                    "known_ransomware_use": "Known",
                },
            )
            link_products()
            office = self._verified(organization, user, Scope.Kind.CIDR, "192.0.2.0/24")
            self._verified(organization, user, Scope.Kind.CIDR, "198.51.100.0/24")
            domain = self._verified(organization, user, Scope.Kind.DOMAIN, "example.com")
            # A recorded discovery, so verifying the training domain never queries the internet.
            # (Monitoring history adds later runs; the first one is the recorded one.)
            run = (
                DiscoveryRun.objects.filter(organization=organization, scope=domain)
                .order_by("started_at", "pk")
                .first()
            ) or DiscoveryRun.objects.create(
                organization=organization, scope=domain, started_by=user, finished_at=now
            )
            for kind, identifier, source, details in LOGISTICS_NAMES:
                Asset.objects.update_or_create(
                    organization=organization,
                    kind=kind,
                    identifier=identifier,
                    defaults={
                        "scope": domain,
                        "status": Asset.Status.CONFIRMED,
                        "discovered_via": source,
                        "details": {"sources": [source], **details},
                        "first_seen": now,
                        "last_seen": now,
                    },
                )
            run.hostnames_found = sum(
                1 for kind, *_ in LOGISTICS_NAMES if kind == Asset.Kind.HOSTNAME
            )
            run.confirmed = len(LOGISTICS_NAMES)
            run.save()
            rows = [
                Row(**{**row.__dict__, "observed_at": now - timedelta(days=3)})
                for row in LOGISTICS_SERVICES
            ]
            batch = run_import(
                organization,
                rows,
                source="inventory",
                uploaded_by=user,
                filename="saltmarsh-logistics.csv",
            )
            # Owner context from the demo: Redis holds customer sessions.
            redis = Asset.objects.get(organization=organization, ip="192.0.2.21", port=6379)
            remediation.update_asset_context(
                redis,
                criticality=Asset.Criticality.HIGH,
                exposure_control="",
                is_decoy=False,
                user=user,
            )
            rules, _ = TestingPolicy.objects.update_or_create(
                scope=office,
                defaults={
                    "level": Level.NON_INTRUSIVE,
                    "rules_of_engagement": RULES,
                    "window_start": WINDOW[0],
                    "window_end": WINDOW[1],
                    "contact": "it-lead@example.com",
                    "max_probes_per_minute": TRAINING_PROBES_PER_MINUTE,
                },
            )
            rules.sign(user)
            rules.save()
        self.stdout.write(
            f"Saltmarsh Logistics: {batch.rows_accepted} services, "
            f"{batch.findings_opened} findings, {len(LOGISTICS_NAMES)} discovered names; "
            "rules of engagement signed at level 2."
        )
