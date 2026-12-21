"""The questions the platform can answer by itself, in the order an insurer's scan would raise them
(research R48.5, ADR 0027).

It only reads what is already stored: no connection is made. A problem that was seen is an answer.
That nothing was seen is one only when everything proven was looked at, and lately.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from django.conf import settings
from django.utils import timezone

from inventory.models import Asset, visible
from knowledge.changes import PREFIX
from posture.models import CheckResult
from posture.services import visible_results
from remediation.combinations import facts
from remediation.models import Finding
from remediation.views import visible_findings
from scopes.models import Scope
from validation.egress import PROTECTED_REFUSAL
from validation.models import Probe, TestRun
from vulns import support

RECENT = timedelta(days=90)  # a whole network takes weeks to walk
RECENT_SETTINGS = timedelta(days=30)  # they are checked every day
VERIFIED, NOT_CHECKED = "verified", "not_checked"
STILL_OPEN = (*Finding.ACTIVE_STATUSES, Finding.Status.ACCEPTED)
SHOWN = 3
CHECKS = CheckResult.Status


@dataclass(frozen=True)
class Seen:
    """One answer: its state, a few words, one line of why, and what was looked at."""

    state: str
    answer: str
    why: str
    looked: str


@dataclass(frozen=True)
class Exposed:
    """A question about services that should not be open to everyone."""

    id: str
    text: str
    fingerprints: frozenset[str]
    # Why a clean look proves nothing. Empty: the ports themselves answer.
    blind: str = ""
    # What a clean look still leaves out.
    besides: str = ""


REMOTE_CONTROL = Exposed(
    "remote-control",
    "Can the internet reach remote control of a computer, such as Remote Desktop?",
    frozenset({"rdp-remote-desktop", "vnc-remote-screen", "telnet"}),
)
MANAGEMENT = Exposed(
    "management-pages",
    "Can the internet reach the pages that manage firewalls, servers or web sites?",
    frozenset(
        {
            "firewall-management",
            "web-admin-panel",
            "exposed-business-server",
            "build-server",
            "kubernetes-control",
            "docker-engine-api",
        }
    ),
    blind="We recognise many of these pages, not all of them.",
)
DATA = Exposed(
    "open-data",
    "Can the internet reach databases or shared files?",
    frozenset(
        {
            "redis",
            "mongodb",
            "elasticsearch",
            "smb-file-sharing",
            PREFIX + "cloud-database-public",
            PREFIX + "cloud-storage-public",
        }
    ),
    besides=" Storage in the cloud is seen only in the accounts you connected.",
)
WAYS_IN = frozenset({"ssl-vpn-gateway", "rdp-remote-desktop", "vnc-remote-screen"})


def _day(moment) -> str:
    return f"{timezone.localtime(moment):%Y-%m-%d}"


def _count(number: int, one: str, many: str = "") -> str:
    return f"{number} {one if number == 1 else many or one + 's'}"


def _names(names) -> str:
    names = list(dict.fromkeys(names))
    more = f" and {len(names) - SHOWN} more" if len(names) > SHOWN else ""
    return ", ".join(names[:SHOWN]) + more


def _refused(run) -> bool:
    """Whether the guard refused something besides protected equipment, so the run has holes."""
    return (
        run.probes_denied > 0
        and run.probes.filter(outcome=Probe.Outcome.DENIED)
        .exclude(detail=PROTECTED_REFUSAL)
        .exists()
    )


class Look:
    """What is known about one organization at one moment."""

    def __init__(self, organization, now=None):
        self.organization = organization
        self.now = now or timezone.now()
        self.since = self.now - RECENT
        self.open = [
            (finding, facts(finding))
            for finding in visible_findings(organization)
            .filter(status__in=STILL_OPEN, asset__is_decoy=False)
            .order_by("-priority_rank", "pk")
        ]

    # --- What was looked at ----------------------------------------------------------------------

    def _walked(self, scope) -> object | None:
        """The day the last address of this network was asked, or None if some were not: the walk
        skips the addresses already on record, which the ordinary test covers."""
        runs = TestRun.objects.filter(
            scope=scope, status=TestRun.Status.COMPLETED, finished_at__gte=self.since
        ).order_by("-finished_at")
        walk = next(
            (r for r in runs.filter(kind=TestRun.Kind.SWEEP) if r.sweep.get("complete")), None
        )
        if walk is None:
            return None
        known = walk.sweep.get("known", 0)
        if not known:
            return walk.finished_at
        if known > settings.ACTIVE_TESTING_MAX_TARGETS:
            return None
        test = next(
            (r for r in runs.filter(kind=TestRun.Kind.SCOPE, probes_sent__gt=0) if not _refused(r)),
            None,
        )
        return min(walk.finished_at, test.finished_at) if test else None

    def networks(self) -> tuple[bool, str]:
        """Whether every proven network was walked whole, and the sentence that says it."""
        if not hasattr(self, "_networks"):
            self._networks = self._look_at_networks()
        return self._networks

    def _look_at_networks(self) -> tuple[bool, str]:
        scopes = list(
            self.organization.scopes.active().filter(kind=Scope.Kind.CIDR).order_by("value")
        )
        if not scopes:
            return False, "No network has been proven to be yours, so none was looked at."
        days = [day for day in map(self._walked, scopes) if day]
        total = _count(len(scopes), "proven network")
        if len(days) < len(scopes):
            return False, (
                f"{len(days)} of {total} looked at whole in the last {RECENT.days} days, address "
                "by address."
            )
        text = f"Every address of {total}, on the ports these questions need, on {_day(min(days))}."
        outside = self._names_outside(scopes)
        if outside:
            text += f" Not looked at: {_count(outside, 'host name')} on other networks."
        return True, text

    def _names_outside(self, scopes) -> int:
        """Confirmed host names with an address no proven network holds."""
        hosts = Asset.objects.filter(
            visible(now=self.now),
            organization=self.organization,
            status=Asset.Status.CONFIRMED,
            is_decoy=False,
            kind__in=[Asset.Kind.DOMAIN, Asset.Kind.HOSTNAME],
        )
        return sum(
            any(
                not any(scope.contains_ip(ip) for scope in scopes)
                for ip in (host.details.get("a") or []) + (host.details.get("aaaa") or [])
            )
            for host in hosts
        )

    # --- Problems seen ---------------------------------------------------------------------------

    def _problems(self, found) -> Seen:
        accepted = sum(f.status == Finding.Status.ACCEPTED for f in found)
        why = f"{_count(len(found), 'problem')} open: {_names(f.asset.endpoint for f in found)}."
        if accepted:
            why += f" You chose to accept the risk of {accepted}; it is still there."
        last = max(f.last_seen for f in found)
        return Seen(VERIFIED, "Yes", why, f"Last seen on {_day(last)}. {self.networks()[1]}")

    def exposed(self, question: Exposed) -> Seen:
        found = [f for f, fact in self.open if fact["fingerprint"] in question.fingerprints]
        if found:
            return self._problems(found)
        whole, looked = self.networks()
        if question.blind:
            return Seen(NOT_CHECKED, "None seen", f"That is not proof. {question.blind}", looked)
        if whole:
            return Seen(
                VERIFIED, "None seen", f"None of those ports answered.{question.besides}", looked
            )
        return Seen(NOT_CHECKED, "None seen", "That is not proof: not all was looked at.", looked)

    def attacked_flaws(self) -> Seen:
        found = [f for f, fact in self.open if fact["kev"]]
        if found:
            return self._problems(found)
        possible = sum(bool(f.decision.get("kev", {}).get("possible")) for f, _ in self.open)
        why = "That is not proof. We do not recognise every product, nor every version."
        if possible:
            why = (
                f"{_count(possible, 'service')} may have one: we do not know the version, so we "
                "cannot tell."
            )
        return Seen(NOT_CHECKED, "None seen", why, self.networks()[1])

    def old_software(self) -> Seen:
        services = Asset.objects.filter(
            visible(now=self.now),
            organization=self.organization,
            kind=Asset.Kind.SERVICE,
            is_decoy=False,
        )
        known = [(asset, support.status(asset).state) for asset in services]
        ended = [asset.endpoint for asset, state in known if state == support.ENDED]
        unknown = sum(state == support.UNKNOWN for _, state in known)
        looked = f"{_count(len(known), 'service')} open to the internet."
        if ended:
            why = f"Its maker no longer fixes {_count(len(ended), 'service')}: {_names(ended)}."
            return Seen(VERIFIED, "Yes", why, looked)
        whole, networks = self.networks()
        if known and whole and not unknown:
            why = "The maker of each one still publishes fixes for the version we know."
            return Seen(VERIFIED, "None seen", why, f"{looked} {networks}")
        if unknown:
            why = f"Of {unknown} we do not know the version, or until when its maker fixes it."
        else:
            why = "That is not proof: not all was looked at."
        return Seen(NOT_CHECKED, "Not known", why, f"{looked} {networks}")

    def late_fixes(self) -> Seen:
        """Immediate and Urgent problems only: the ones a deadline is for."""
        serious = [Finding.Priority.IMMEDIATE, Finding.Priority.URGENT]
        findings = list(
            visible_findings(self.organization).filter(priority__in=serious, asset__is_decoy=False)
        )
        if not findings:
            why = "No serious problem is on record, so there is no fix to judge."
            return Seen(NOT_CHECKED, "Not known", why, "The problems on record.")
        active = [f for f in findings if f.is_active]
        late = [f for f in active if f.due_at and f.due_at <= self.now]
        accepted = sum(f.status == Finding.Status.ACCEPTED for f in findings)
        proven = sum(f.verified_fixed_at is not None and not f.is_active for f in findings)
        why = (
            f"{len(active)} still open, {len(late)} of them past their deadline. "
            f"{proven} fixed, and a new test proved it."
        )
        if accepted:
            why += f" You chose to accept the risk of {accepted}."
        first = min(f.first_seen for f in findings)
        looked = f"{_count(len(findings), 'serious problem')} on record since {_day(first)}."
        return Seen(VERIFIED, f"{len(late)} late" if late else "None late", why, looked)

    # --- Settings --------------------------------------------------------------------------------

    def _settings(
        self, names: list[str], checks: tuple[str, ...], good: str, what: str, silent: str = ""
    ) -> Seen:
        """The latest results of these checks for these names. An old one is missing, and so is one
        that got no answer, unless ``silent`` says what that means for this check."""
        latest = [
            r
            for r in visible_results(self.organization)
            .filter(check_id__in=checks, checked_at__gte=self.now - RECENT_SETTINGS)
            .exclude(status=CHECKS.INFO)
            .select_related("asset")
            if r.asset.identifier in names
        ]
        results = [r for r in latest if r.status != CHECKS.ERROR]
        quiet = {r.asset.identifier for r in latest if r.status == CHECKS.ERROR} if silent else ()
        done = {(r.asset.identifier, r.check_id) for r in results}
        whole = [name for name in names if all((name, check) in done for check in checks)]
        looked = f"{len(whole)} of {_count(len(names), what)}"
        looked += (
            f", the oldest result from {_day(min(r.checked_at for r in results))}."
            if results
            else "."
        )
        bad = [r for r in results if r.status in (CHECKS.FAIL, CHECKS.WARN)]
        if bad:
            worst = min(bad, key=lambda r: (r.status != CHECKS.FAIL, r.asset.identifier))
            where = {r.asset.identifier for r in bad}
            why = f"{worst.asset.identifier}: {worst.summary}"
            if len(where) > 1:
                why += f" Also {_names(sorted(where - {worst.asset.identifier}))}."
            return Seen(VERIFIED, "Not everywhere", why, looked)
        if whole and len(whole) + len(quiet) == len(names):
            if quiet:
                good += f" Not judged: {_names(sorted(quiet))}. {silent}"
            return Seen(VERIFIED, "Yes", good, looked)
        return Seen(
            NOT_CHECKED, "Not known", "Some were not checked lately, or gave no answer.", looked
        )

    def forged_mail(self) -> Seen:
        domains = self.organization.scopes.active().filter(kind=Scope.Kind.DOMAIN)
        return self._settings(
            list(domains.values_list("value", flat=True)),
            ("spf", "dmarc"),
            "The records say who may send mail for you, and to refuse the rest.",
            "proven domain",
        )

    def encryption(self) -> Seen:
        hosts = [
            host.identifier
            for host in Asset.objects.filter(
                visible(now=self.now),
                organization=self.organization,
                status=Asset.Status.CONFIRMED,
                is_decoy=False,
                kind__in=[Asset.Kind.DOMAIN, Asset.Kind.HOSTNAME],
            )
            if any(host.details.get(key) for key in ("a", "aaaa", "cname"))
        ]
        return self._settings(
            hosts,
            ("tls",),
            "The certificate is good and the old versions are off.",
            "host name",
            silent="No answer on the encrypted port: no web site, or one without encryption.",
        )

    # --- Next to a declared answer ---------------------------------------------------------------

    def ways_in(self) -> str:
        """What a second step for remote access would have to protect, as seen from outside."""
        found = [f.asset.endpoint for f, fact in self.open if fact["fingerprint"] in WAYS_IN]
        if not found:
            return ""
        return (
            f"From outside we see {_count(len(found), 'way in', 'ways in')}: {_names(found)}. We "
            "cannot see whether it asks for a second step."
        )


def answers(look: Look):
    """Each question with its answer: id, text and ``Seen``."""
    for question in (REMOTE_CONTROL, MANAGEMENT, DATA):
        yield question.id, question.text, look.exposed(question)
    yield (
        "attacked-flaws",
        "Does anything on the internet have a flaw that attackers already use?",
        look.attacked_flaws(),
    )
    yield (
        "old-software",
        "Does anything on the internet run software its maker no longer fixes?",
        look.old_software(),
    )
    yield "late-fixes", "Are serious problems fixed on time?", look.late_fixes()
    yield (
        "forged-mail",
        "Do your domains tell others to refuse mail forged in your name?",
        look.forged_mail(),
    )
    yield (
        "encryption",
        "Do your web sites use good encryption and a valid certificate?",
        look.encryption(),
    )
