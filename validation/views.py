from datetime import timedelta

from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.db.models import Count
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from core import background
from core.audit import record
from orgs.access import org_member_required
from orgs.models import Membership

from . import connections, engine, tasks
from .forms import PolicyForm, SimulationForm
from .models import Level, Probe, TestingControl, TestRun

ANALYST = Membership.Role.ANALYST
ADMIN = Membership.Role.ADMIN


def _control(organization) -> TestingControl:
    control, _ = TestingControl.objects.get_or_create(organization=organization)
    return control


@require_GET
@org_member_required()
def overview(request):
    organization = request.organization
    scopes = []
    for scope in organization.scopes.active().order_by("kind", "value"):
        policy = engine.policy_for(scope)
        scopes.append({"scope": scope, "policy": policy, "effective": policy.effective_level()})
    runs = list(TestRun.objects.filter(organization=organization).select_related("scope")[:20])
    return render(
        request,
        "validation/overview.html",
        {
            "organization": organization,
            "control": _control(organization),
            "scopes": scopes,
            "runs": runs,
            "any_running": any(run.status == TestRun.Status.RUNNING for run in runs),
            "is_admin": request.membership.has_role(ADMIN),
            "levels": Level,
        },
    )


LEVEL_SCOPE = {
    Level.PASSIVE: "Public records, imports and posture checks only. No test traffic.",
    Level.SAFE_ACTIVE: "TCP connections to the service ports in the knowledge packs, banner reads, "
    "one TLS handshake and one HTTP request per web service.",
    Level.NON_INTRUSIVE: "Level 1, plus read-only checks that confirm a weakness without changing "
    "the tested system, and an optional external engine pinned by version and hash with intrusive, "
    "denial-of-service, fuzzing, brute-force and remote-code-execution templates excluded.",
    Level.SIMULATION: "Level 2, plus controlled simulations: one login attempt with a credential "
    "supplied by the owner, and a check of the usual administration-panel locations.",
}


@require_GET
@org_member_required()
def rules_document(request, scope_id):
    """The signed rules of engagement for one scope, laid out to print or save as PDF."""
    scope = get_object_or_404(request.organization.scopes.all(), pk=scope_id)
    current = engine.policy_for(scope)
    record(
        "testing.rules_viewed", request=request, organization=request.organization, target=current
    )
    return render(
        request,
        "validation/rules.html",
        {
            "organization": request.organization,
            "scope": scope,
            "policy": current,
            "effective": current.effective_level(),
            "allowed": LEVEL_SCOPE[current.effective_level()],
            "requested": LEVEL_SCOPE[current.level],
        },
    )


@require_http_methods(["GET", "POST"])
@org_member_required()
def policy(request, scope_id):
    organization = request.organization
    scope = get_object_or_404(organization.scopes.active(), pk=scope_id)
    current = engine.policy_for(scope)
    is_admin = request.membership.has_role(ADMIN)
    form = PolicyForm(instance=current) if is_admin else None
    if request.method == "POST":
        if not is_admin:
            raise PermissionDenied
        form = PolicyForm(request.POST, instance=current)
        if form.is_valid():
            signed = form.save(commit=False)
            signed.sign(request.user)
            signed.save()
            record(
                "testing.policy_signed",
                request=request,
                organization=organization,
                target=signed,
                level=signed.level,
            )
            messages.success(request, "Rules of engagement signed.")
            return redirect("validation:policy", organization.slug, scope.pk)
    return render(
        request,
        "validation/policy.html",
        {
            "organization": organization,
            "scope": scope,
            "policy": current,
            "form": form,
            "effective": current.effective_level(),
            "window_open": current.in_window(),
            "window_text": engine.window_text(current),
            "can_approve": is_admin
            and current.level == Level.SIMULATION
            and current.is_signed
            and current.is_sealed
            and current.signed_by_id != request.user.pk
            and not current.level3_approved,
            "simulation_form": SimulationForm() if is_admin and current.level3_approved else None,
            "sweep": engine.sweep_status(scope, current),
            "is_admin": is_admin,
        },
    )


@require_POST
@org_member_required(ADMIN)
def approve_level3(request, scope_id):
    scope = get_object_or_404(request.organization.scopes.active(), pk=scope_id)
    current = engine.policy_for(scope)
    if current.level != Level.SIMULATION or not current.is_signed or not current.is_sealed:
        messages.error(request, "There is no signed level 3 request to approve.")
    elif current.signed_by_id == request.user.pk:
        messages.error(request, "A second administrator must approve level 3.")
    else:
        current.approve_level3(request.user)
        current.save(
            update_fields=[
                "level3_approved_by",
                "level3_approved_at",
                "level3_signature",
                "updated_at",
            ]
        )
        record(
            "testing.level3_approved",
            request=request,
            organization=request.organization,
            target=current,
        )
        messages.success(request, "Level 3 approved.")
    return redirect("validation:policy", request.organization.slug, scope.pk)


def _cannot_start(request, scope):
    """A redirect that explains why no test can start now, or None."""
    if _control(request.organization).stopped:
        messages.error(request, "Testing is stopped. Resume it first.")
        return redirect("validation:overview", request.organization.slug)
    current = engine.policy_for(scope)
    if not current.in_window():
        messages.error(
            request,
            f"Outside the testing window. {engine.window_text(current)} "
            "Start the test then, or change the window in the rules of engagement.",
        )
        return redirect("validation:policy", request.organization.slug, scope.pk)
    running = TestRun.objects.filter(
        scope=scope,
        status=TestRun.Status.RUNNING,
        started_at__gte=timezone.now() - timedelta(hours=2),
    ).first()
    if running is not None:
        messages.info(request, "A test is already running on this scope.")
        return redirect("validation:run", request.organization.slug, running.pk)
    return None


@require_POST
@org_member_required(ADMIN)
def start(request, scope_id):
    scope = get_object_or_404(request.organization.scopes.active(), pk=scope_id)
    refusal = _cannot_start(request, scope)
    if refusal is not None:
        return refusal
    try:
        run = engine.start_run(scope, user=request.user)
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
        return redirect("validation:policy", request.organization.slug, scope.pk)
    record(
        "testing.run_started",
        request=request,
        organization=request.organization,
        target=run,
        level=run.level,
    )
    background.start(tasks.execute_run, run.pk)
    messages.success(request, f"Test started at level {run.level}.")
    return redirect("validation:run", request.organization.slug, run.pk)


@require_POST
@org_member_required(ADMIN)
def sweep(request, scope_id):
    """The check of a whole verified network: level 1 on the next addresses nobody listed."""
    scope = get_object_or_404(request.organization.scopes.active(), pk=scope_id)
    refusal = _cannot_start(request, scope)
    if refusal is not None:
        return refusal
    try:
        run = engine.start_sweep(scope, user=request.user)
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
        return redirect("validation:policy", request.organization.slug, scope.pk)
    record(
        "testing.sweep_started",
        request=request,
        organization=request.organization,
        target=run,
        network=scope.value,
    )
    background.start(tasks.execute_run, run.pk)
    messages.success(request, "Check of the whole network started, at level 1.")
    return redirect("validation:run", request.organization.slug, run.pk)


@require_POST
@org_member_required(ADMIN)
def emergency_stop(request):
    control = _control(request.organization)
    control.stopped = request.POST.get("action") != "resume"
    control.changed_by = request.user
    control.changed_at = timezone.now()
    control.save()
    if control.stopped:
        TestRun.objects.filter(
            organization=request.organization, status=TestRun.Status.RUNNING
        ).update(status=TestRun.Status.STOPPED, finished_at=timezone.now())
    record(
        "testing.stopped" if control.stopped else "testing.resumed",
        request=request,
        organization=request.organization,
    )
    messages.success(request, "All tests stopped." if control.stopped else "Testing resumed.")
    return redirect("validation:overview", request.organization.slug)


@require_GET
@org_member_required()
def run_detail(request, run_id):
    run = get_object_or_404(TestRun.objects.filter(organization=request.organization), pk=run_id)
    if run.status == TestRun.Status.RUNNING:
        # The counters are saved when the run ends; while it runs, the probe log has them.
        counts = dict(
            run.probes.values_list("outcome").annotate(total=Count("id")).order_by("outcome")
        )
        run.probes_denied = counts.get(Probe.Outcome.DENIED, 0)
        run.probes_sent = sum(counts.values()) - run.probes_denied
        run.open_services = run.probes.filter(action="tcp", outcome=Probe.Outcome.OPEN).count()
        run.issues_found = counts.get(Probe.Outcome.ISSUE, 0)
    return render(
        request,
        "validation/run.html",
        {
            "organization": request.organization,
            "run": run,
            "probes": run.probes.all()[:500],
            "record": connections.check(run) if run.status != TestRun.Status.RUNNING else None,
        },
    )


@require_POST
@org_member_required(ADMIN)
def simulate(request, scope_id):
    scope = get_object_or_404(request.organization.scopes.active(), pk=scope_id)
    form = SimulationForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Check the simulation fields.")
        return redirect("validation:policy", request.organization.slug, scope.pk)
    data = form.cleaned_data
    try:
        run, outcome = engine.simulate(scope, user=request.user, request=request, **data)
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
        return redirect("validation:policy", request.organization.slug, scope.pk)
    (messages.error if outcome.issue else messages.success)(request, outcome.detail)
    return redirect("validation:run", request.organization.slug, run.pk)


@require_POST
@org_member_required(ANALYST)
def retest(request, finding_id):
    from remediation.views import visible_findings

    finding = get_object_or_404(visible_findings(request.organization), pk=finding_id)
    try:
        _, result = engine.retest(finding, user=request.user, request=request)
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    else:
        finding.refresh_from_db()
        if result is engine.RetestResult.FIXED and finding.verification.get("recorded"):
            messages.success(
                request,
                "Verified fixed (practice): the scenario's recorded answer says the port is "
                "closed. No connection was opened. With a real organization, this is where the "
                "retest connects to the service.",
            )
        elif result is engine.RetestResult.FIXED:
            messages.success(request, "Verified fixed: the retest no longer finds the issue.")
        elif result is engine.RetestResult.HELD:
            messages.warning(
                request,
                "Closed from outside, not verified yet: the retest no longer finds the service. "
                + finding.status_note,
            )
        elif finding.verification.get("why") == engine.NO_FIX_REPORTED:
            messages.warning(
                request,
                "No conclusion: the service no longer answers, but nobody has reported a fix, and "
                "a service that is stopped for a while looks the same. Report it as fixed, "
                "saying what was changed, then retest.",
            )
        elif result is engine.RetestResult.INCONCLUSIVE:
            messages.warning(
                request,
                "No conclusion: the service gave no clear answer, and silence does not prove a "
                "fix. The finding stays as it was.",
            )
        else:
            messages.error(request, "Still present: the retest found the issue again.")
    return redirect("remediation:detail", request.organization.slug, finding.pk)
