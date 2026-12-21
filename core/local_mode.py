"""Local mode: one person on their own computer uses the platform without signing in.

Every request from this computer is served as a local administrator, so the whole platform can be
tried in a browser in one step. There are two local administrators because attestations, notices
and level 3 testing need a second person to approve; the header switches between them. A third
local account is a consultant, who belongs to no organization and sees only what the training
organizations granted it (ADR 0019).

Three guards keep this to one computer:

* settings refuse ``LOCAL_MODE`` outside ``DJANGO_ENV=development`` and with any host name other
  than this computer's, so a DNS-rebinding page cannot reach it;
* this middleware refuses every request that does not come from a loopback address;
* ``manage.py runlocal`` listens on a loopback address only.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
import time

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model, login
from django.core.exceptions import MiddlewareNotUsed
from django.core.management import call_command
from django.db import connection
from django.http import Http404, HttpResponseForbidden
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from orgs.models import Membership, Organization

# (username, display name). No local account has a usable password: nobody can sign in as them.
LOCAL_USERS = (
    ("local-admin", "Local admin"),
    ("local-admin-2", "Second admin"),
)
# Not an administrator, not staff and a member of nothing: it reaches organizations by grants only.
LOCAL_CONSULTANT = ("local-consultant", "Consultant")
LOCAL_CONSULTANT_FIRM = "Tidewater Advisory (training)"
TRAINING_SCENARIOS = ("logistics", "water")
DAY = 24 * 60 * 60

logger = logging.getLogger(__name__)


def is_loopback(request) -> bool:
    try:
        return ipaddress.ip_address(request.META.get("REMOTE_ADDR", "")).is_loopback
    except ValueError:
        return False


def ensure_local_users() -> list:
    """Create both local administrators and make them administrators of every organization."""
    user_model = get_user_model()
    users = []
    for username, display_name in LOCAL_USERS:
        user, created = user_model.objects.get_or_create(
            username=username, defaults={"first_name": display_name}
        )
        if created or user.has_usable_password() or not (user.is_active and user.is_superuser):
            user.set_unusable_password()
            user.is_active = user.is_staff = user.is_superuser = True
            user.save()
        users.append(user)
    for organization in Organization.objects.all():
        for user in users:
            membership, created = Membership.objects.get_or_create(
                user=user, organization=organization, defaults={"role": Membership.Role.ADMIN}
            )
            if not created and membership.role != Membership.Role.ADMIN:
                membership.role = Membership.Role.ADMIN
                membership.save(update_fields=["role"])
    return users


def prepare(stdout=None) -> list:
    """Bring a local database up to date. A new, empty one gets both training scenarios."""
    call_command("migrate", interactive=False, verbosity=0)
    _end_interrupted_jobs()
    users = ensure_local_users()
    if not Organization.objects.exists():
        for scenario in TRAINING_SCENARIOS:
            call_command(
                "load_training_data",
                username=users[0].username,
                scenario=scenario,
                history=True,
                stdout=stdout,
            )
        users = ensure_local_users()
    _add_monitoring_history(users[0])
    _add_lookalikes(users[0])
    _add_packages(users[0])
    _add_pages(users[0])
    _add_networks(users[0])
    _add_dmarc(users[0])
    _add_assistant(users[0])
    _add_cloud(users[0])
    # Before the tickets: the training story sends the register's findings too.
    _add_vendors(users[0])
    _add_integrations(users[0])
    _add_receipt(users[0])
    _add_program(users[0])
    _add_consulting(users[0])
    _add_pass(users[0])
    return users


def _add_monitoring_history(user) -> None:
    """Give the logistics training scenario a week of surface monitoring, once, also in a
    database created before monitoring existed."""
    from inventory.management.commands.load_training_data import DEFAULT_NAMES
    from monitoring.training import record_training_history

    Organization.objects.filter(name__in=DEFAULT_NAMES.values(), is_training=False).update(
        is_training=True
    )
    organization = Organization.objects.filter(name=DEFAULT_NAMES["logistics"]).first()
    if organization is not None:
        record_training_history(organization, user)


def _add_lookalikes(user) -> None:
    """Give the logistics training scenario its look-alike domains, the assistants' answers and
    what people wrote down, once, also in a database created before they existed."""
    from brandaudit.training import record_training_answers
    from disclosure.training import record_training_disclosure
    from insurance.training import record_training_declarations
    from inventory.management.commands.load_training_data import DEFAULT_NAMES
    from leaks.training import record_training_leaks
    from lookalikes.training import record_training_check
    from reposecrets.training import record_training_secrets

    organization = Organization.objects.filter(
        name=DEFAULT_NAMES["logistics"], is_training=True
    ).first()
    if organization is not None:
        record_training_check(organization, user)
        record_training_answers(organization, user)
        record_training_disclosure(organization, user)
        record_training_leaks(organization, user)
        record_training_declarations(organization, user)
        record_training_secrets(organization, user)


def _add_packages(user) -> None:
    """Give the logistics training scenario its two dependency files, once, also in a database
    created before package names were looked at."""
    from inventory.management.commands.load_training_data import DEFAULT_NAMES
    from packages.training import record_training_packages

    organization = Organization.objects.filter(
        name=DEFAULT_NAMES["logistics"], is_training=True
    ).first()
    if organization is not None:
        record_training_packages(organization, user)


def _add_pages(user) -> None:
    """Give the logistics training scenario its two web pages, its two tripwires and its
    call-back drills, once, also in a database created before they existed."""
    from callbacks.training import record_training_callbacks
    from intel.training import record_training_tripwires
    from inventory.management.commands.load_training_data import DEFAULT_NAMES
    from pages.training import record_training_pages

    organization = Organization.objects.filter(
        name=DEFAULT_NAMES["logistics"], is_training=True
    ).first()
    if organization is not None:
        record_training_pages(organization, user)
        record_training_tripwires(organization, user)
        record_training_callbacks(organization, user)


def _add_networks(user) -> None:
    """Give the logistics training scenario its network search and the first check of its office
    network, once, also in a database created before they existed."""
    from inventory.management.commands.load_training_data import DEFAULT_NAMES
    from networks.training import record_training_search
    from validation.training import record_training_sweep

    organization = Organization.objects.filter(
        name=DEFAULT_NAMES["logistics"], is_training=True
    ).first()
    if organization is not None:
        record_training_search(organization, user)
        record_training_sweep(organization)


def _add_dmarc(user) -> None:
    """Give the logistics training scenario its DMARC reports, and the days that are missing
    since the last start, also in a database created before the reports existed."""
    from dmarc.training import record_training_reports
    from inventory.management.commands.load_training_data import DEFAULT_NAMES

    organization = Organization.objects.filter(
        name=DEFAULT_NAMES["logistics"], is_training=True
    ).first()
    if organization is not None:
        record_training_reports(organization, user)


def _add_assistant(user) -> None:
    """Turn the remediation assistant on (offline) in every training organization, and give the
    logistics scenario its two drafts, once, also in a database created before the assistant."""
    from assistant.training import enable, record_training_drafts
    from inventory.management.commands.load_training_data import DEFAULT_NAMES

    for organization in Organization.objects.filter(is_training=True):
        enable(organization)
        if organization.name == DEFAULT_NAMES["logistics"]:
            record_training_drafts(organization, user)


def _add_cloud(user) -> None:
    """Give the logistics training scenario its recorded AWS account and first check, once, also
    in a database created before the cloud connector existed."""
    from cloud.training import record_training_check
    from inventory.management.commands.load_training_data import DEFAULT_NAMES

    organization = Organization.objects.filter(
        name=DEFAULT_NAMES["logistics"], is_training=True
    ).first()
    if organization is not None:
        record_training_check(organization, user)


def _add_integrations(user) -> None:
    """Give the logistics training scenario its recorded GitHub repository and Slack channel,
    once, also in a database created before ticket integrations existed."""
    from integrations.training import record_training_integrations
    from inventory.management.commands.load_training_data import DEFAULT_NAMES

    organization = Organization.objects.filter(
        name=DEFAULT_NAMES["logistics"], is_training=True
    ).first()
    if organization is not None:
        record_training_integrations(organization, user)


def _add_vendors(user) -> None:
    """Give the logistics training scenario its vendor access register, once, also in a database
    created before the register existed."""
    from inventory.management.commands.load_training_data import DEFAULT_NAMES
    from vendors.training import record_training_vendors

    organization = Organization.objects.filter(
        name=DEFAULT_NAMES["logistics"], is_training=True
    ).first()
    if organization is not None:
        record_training_vendors(organization, user)


def _add_receipt(user) -> None:
    """Give the logistics training scenario its receipt of a fix, once, also in a database created
    before receipts existed."""
    from inventory.management.commands.load_training_data import DEFAULT_NAMES
    from receipts.training import record_training_receipt

    organization = Organization.objects.filter(
        name=DEFAULT_NAMES["logistics"], is_training=True
    ).first()
    if organization is not None:
        record_training_receipt(organization, user)


def _add_pass(user) -> None:
    """Give the logistics training scenario an ended pass for a program, once, also in a database
    created before passes existed."""
    from api.training import record_training_pass
    from inventory.management.commands.load_training_data import DEFAULT_NAMES

    organization = Organization.objects.filter(
        name=DEFAULT_NAMES["logistics"], is_training=True
    ).first()
    if organization is not None:
        record_training_pass(organization, user)


def ensure_local_consultant():
    """The local consultant account and its consultant profile, never a member or staff."""
    from consulting.models import Consultant

    username, display_name = LOCAL_CONSULTANT
    user, created = get_user_model().objects.get_or_create(
        username=username, defaults={"first_name": display_name}
    )
    if created or user.has_usable_password() or user.is_staff or user.is_superuser:
        user.set_unusable_password()
        user.is_active = True
        user.is_staff = user.is_superuser = False
        user.save()
    Consultant.objects.get_or_create(user=user, defaults={"firm": LOCAL_CONSULTANT_FIRM})
    return user


def _add_consulting(user) -> None:
    """Give the training organizations a score history and let the local consultant in, once,
    also in a database created before consultants existed."""
    from consulting.training import record_training_grants, record_training_scores
    from inventory.management.commands.load_training_data import DEFAULT_NAMES

    organizations = list(
        Organization.objects.filter(name__in=DEFAULT_NAMES.values(), is_training=True)
    )
    for organization in organizations:
        record_training_scores(organization)
    record_training_grants(ensure_local_consultant(), organizations, granted_by=user)


def _add_program(user) -> None:
    """Let the logistics training scenario take part in a help program, once, also in a database
    created before programs existed. The local consultant helps to run it."""
    from inventory.management.commands.load_training_data import DEFAULT_NAMES
    from programs.models import Program
    from programs.training import NAME, record_training_program

    organization = Organization.objects.filter(
        name=DEFAULT_NAMES["logistics"], is_training=True
    ).first()
    if organization is not None:
        record_training_program(organization, user)
        for program in Program.objects.filter(name=NAME):
            program.staff.add(ensure_local_consultant())


def _end_interrupted_jobs() -> None:
    """Background jobs run inside the local server: any still marked as running were cut short."""
    from django.utils import timezone

    from assistant.models import Draft
    from cloud.models import CloudCheck
    from inventory.models import DiscoveryRun
    from lookalikes.models import LookalikeCheck
    from networks.models import NetworkSearch
    from validation.models import TestRun

    now = timezone.now()
    note = "Interrupted: the local server stopped before it ended."
    TestRun.objects.filter(status=TestRun.Status.RUNNING).update(
        status=TestRun.Status.STOPPED, summary=note, finished_at=now
    )
    DiscoveryRun.objects.filter(finished_at__isnull=True).update(errors=[note], finished_at=now)
    LookalikeCheck.objects.filter(finished_at__isnull=True).update(errors=[note], finished_at=now)
    NetworkSearch.objects.filter(finished_at__isnull=True).update(errors=[note], finished_at=now)
    Draft.objects.filter(status=Draft.Status.PENDING).update(
        status=Draft.Status.FAILED, error=note, finished_at=now
    )
    CloudCheck.objects.filter(status=CloudCheck.Status.RUNNING).update(
        status=CloudCheck.Status.FAILED, error=note, finished_at=now
    )


def _sign_in(request, user) -> None:
    login(request, user, backend=settings.AUTHENTICATION_BACKENDS[0])


class LocalModeMiddleware:
    """Serve every request from this computer as the first local administrator."""

    def __init__(self, get_response):
        if not settings.LOCAL_MODE:
            raise MiddlewareNotUsed
        self.get_response = get_response

    def __call__(self, request):
        if not is_loopback(request):
            return HttpResponseForbidden(
                "Local mode answers requests from this computer only.", content_type="text/plain"
            )
        # The API takes a pass and nothing else, here too (ADR 0029).
        if not request.path.startswith("/api/") and not request.user.is_authenticated:
            _sign_in(request, ensure_local_users()[0])
        return self.get_response(request)


def switch_user(request):
    """Act as the other local administrator, for steps that need a second person."""
    if not settings.LOCAL_MODE:
        raise Http404
    return _switch_user(request)


@require_POST
def _switch_user(request):
    users = {user.username: user for user in ensure_local_users()}
    wanted = request.POST.get("username", "")
    if wanted == LOCAL_CONSULTANT[0]:
        users[wanted] = ensure_local_consultant()
    user = users.get(wanted)
    if user is None:
        raise Http404
    _sign_in(request, user)
    messages.info(request, f"You are now {user.first_name}.")
    if user.username == LOCAL_CONSULTANT[0]:
        # A consultant sees only what was granted: start from the portfolio, not this page.
        return redirect("portfolio")
    next_url = request.POST.get("next", "")
    if not url_has_allowed_host_and_scheme(
        next_url, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        next_url = reverse("orgs:list")
    return redirect(next_url)


def switch_targets(user) -> list[tuple[str, str]]:
    """The local accounts the header offers to switch to, if ``user`` is a local one: the other
    administrator and the consultant, or back to the first administrator."""
    username = getattr(user, "username", None)
    if username == LOCAL_CONSULTANT[0]:
        return [LOCAL_USERS[0]]
    if username not in [name for name, _ in LOCAL_USERS]:
        return []
    return [pair for pair in LOCAL_USERS if pair[0] != username] + [LOCAL_CONSULTANT]


# --- Periodic jobs ---------------------------------------------------------------------------
# A local server has no Celery beat or worker: run the same schedule in a thread of the server.


def start_schedule() -> threading.Thread:
    thread = threading.Thread(target=_schedule_loop, name="local-schedule", daemon=True)
    thread.start()
    return thread


def start_tutorial(stdout=None) -> threading.Thread | None:
    """Serve the tutorial (``tutorial/serve.py``) next to the platform, so the Tutorial button
    works."""
    path = settings.BASE_DIR / "tutorial" / "serve.py"
    return _serve(settings.TUTORIAL_URL, path, path.parent, "tutorial", stdout)


def start_site(stdout=None) -> threading.Thread | None:
    """Serve the project's site (``site/serve.py``) if it was built on this computer, so "About
    the project" opens it. Without it that link goes to the repository (core/project.py)."""
    from . import project

    dist = project.built_site()
    if dist is None:
        return None
    return _serve(settings.SITE_URL, settings.BASE_DIR / "site" / "serve.py", dist, "site", stdout)


def _serve(address: str, path, folder, name: str, stdout) -> threading.Thread | None:
    """Run the server written in ``path`` on this computer, in the background.

    Only when ``address`` points at this computer. If its port is already taken (it is running on
    its own, for example) nothing is started.
    """
    import http.server
    import importlib.util
    from functools import partial
    from urllib.parse import urlsplit

    url = urlsplit(address or "")
    if url.hostname not in {"localhost", "127.0.0.1"} or not url.port:
        return None
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location(f"pinkward_{name}_serve", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    handler = partial(module.Handler, directory=str(folder))

    class Server(http.server.ThreadingHTTPServer):
        # Without address reuse a second server on the same port fails, on Windows too.
        allow_reuse_address = False
        allow_reuse_port = False
        # The browser asks for many files at once; the default queue of 5 refuses some of them.
        request_queue_size = 128

    try:
        server = Server(("127.0.0.1", url.port), handler)
    except OSError:
        return None
    thread = threading.Thread(target=server.serve_forever, name=f"local-{name}", daemon=True)
    thread.start()
    if stdout is not None:
        stdout.write(f"{name.capitalize()} on http://localhost:{url.port}/")
    return thread


def _schedule_loop() -> None:
    last: dict[str, float] = {}
    started = time.monotonic()
    while True:
        try:
            run_due_jobs(last, now=time.monotonic(), started=started)
        finally:
            connection.close()  # this thread's own connection
        time.sleep(60)


def run_due_jobs(last: dict[str, float], *, now: float, started: float) -> list[str]:
    """Run each job of the beat schedule that is due. Returns the names of the jobs that ran.

    Daily or more frequent jobs run once when the server starts (vulnerability context, posture,
    score history); longer ones, such as the weekly discovery, wait for their first interval.
    """
    from config.celery import app

    app.loader.import_default_modules()
    ran = []
    for name, entry in settings.CELERY_BEAT_SCHEDULE.items():
        every = entry["schedule"]
        previous = last.get(name)
        if previous is None and every > DAY and now - started < every:
            continue
        if previous is not None and now - previous < every:
            continue
        last[name] = now
        try:
            app.tasks[entry["task"]]()
        except Exception:
            logger.exception("Scheduled job %s failed", name)
        ran.append(name)
    return ran
