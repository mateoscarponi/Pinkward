import ipaddress

from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_POST

from core.audit import record
from core.decorators import staff_required
from orgs.access import org_member_required
from orgs.models import Membership

from . import verification
from .forms import AttestationDecisionForm, ProofStartForm, ScopeForm
from .models import OwnershipProof, Scope

ADMIN = Membership.Role.ADMIN


def _instructions(proof: OwnershipProof) -> dict:
    scope = proof.scope
    if proof.method == OwnershipProof.Method.DNS_TXT:
        return {
            "txt_names": [verification.dns_txt_name(scope)],
            "txt_value": verification.expected_txt(proof),
        }
    if proof.method == OwnershipProof.Method.REVERSE_DNS_TXT:
        return {
            "txt_names": verification.reverse_dns_names(ipaddress.ip_network(scope.value)),
            "txt_value": verification.expected_txt(proof),
        }
    if proof.method == OwnershipProof.Method.REGISTRY_RDNS:
        return {"registry": True}
    if proof.method == OwnershipProof.Method.HTTPS_FILE:
        return {
            "https_url": f"https://{scope.value}{verification.https_path(proof)}",
            "file_body": proof.token,
        }
    return {}


def _scope_list_context(request, form=None):
    scopes = request.organization.scopes.prefetch_related("proofs")
    if form is None and request.membership.has_role(ADMIN):
        form = ScopeForm(organization=request.organization)
    return {"organization": request.organization, "scopes": scopes, "form": form}


@require_GET
@org_member_required()
def scope_list(request):
    return render(request, "scopes/list.html", _scope_list_context(request))


@require_POST
@org_member_required(ADMIN)
def scope_create(request):
    form = ScopeForm(request.POST, organization=request.organization)
    if not form.is_valid():
        return render(request, "scopes/list.html", _scope_list_context(request, form), status=400)
    scope = Scope.objects.create(
        organization=request.organization,
        kind=form.cleaned_data["kind"],
        value=form.cleaned_data["value"],
        label=form.cleaned_data["label"],
        created_by=request.user,
    )
    record("scope.created", request=request, organization=request.organization, target=scope)
    messages.success(request, f"Scope {scope.value} added. Now prove that you control it.")
    return redirect("scopes:detail", request.organization.slug, scope.pk)


@require_GET
@org_member_required()
def scope_detail(request, scope_id):
    scope = get_object_or_404(Scope, pk=scope_id, organization=request.organization)
    proofs = [
        {"proof": proof, "instructions": _instructions(proof)}
        for proof in scope.proofs.select_related("requested_by", "attested_by")
    ]
    methods = verification.methods_for(scope)
    return render(
        request,
        "scopes/detail.html",
        {
            "organization": request.organization,
            "scope": scope,
            "proofs": proofs,
            "methods": [(m, OwnershipProof.Method(m).label) for m in methods],
            "can_manage": request.membership.has_role(ADMIN),
            "start_form": ProofStartForm(),
        },
    )


@require_POST
@org_member_required(ADMIN)
def proof_start(request, scope_id):
    scope = get_object_or_404(Scope, pk=scope_id, organization=request.organization)
    form = ProofStartForm(request.POST)
    if form.is_valid():
        try:
            verification.start_proof(
                scope,
                form.cleaned_data["method"],
                requested_by=request.user,
                note=form.cleaned_data["note"],
                request=request,
            )
            messages.success(request, "Challenge created. Follow the instructions below.")
        except ValidationError as exc:
            messages.error(request, " ".join(exc.messages))
    else:
        messages.error(request, "Choose a valid proof method.")
    return redirect("scopes:detail", request.organization.slug, scope.pk)


@require_POST
@org_member_required(ADMIN)
def proof_check(request, scope_id, proof_id):
    proof = get_object_or_404(
        OwnershipProof.objects.select_related("scope"),
        pk=proof_id,
        scope_id=scope_id,
        scope__organization=request.organization,
    )
    try:
        result = verification.check_proof(proof, request=request)
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    else:
        (messages.success if result.ok else messages.warning)(request, result.detail)
    return redirect("scopes:detail", request.organization.slug, scope_id)


@require_POST
@org_member_required(ADMIN)
def proof_revoke(request, scope_id, proof_id):
    proof = get_object_or_404(
        OwnershipProof, pk=proof_id, scope_id=scope_id, scope__organization=request.organization
    )
    verification.revoke(proof, actor=request.user, request=request)
    messages.success(request, "Proof revoked.")
    return redirect("scopes:detail", request.organization.slug, scope_id)


@require_GET
@staff_required
def attestation_queue(request):
    pending = OwnershipProof.objects.filter(
        method=OwnershipProof.Method.ATTESTATION, status=OwnershipProof.Status.PENDING
    ).select_related("scope__organization", "requested_by")
    return render(
        request,
        "scopes/attestation_queue.html",
        {"pending": pending, "form": AttestationDecisionForm()},
    )


@require_POST
@staff_required
def attestation_decide(request, proof_id):
    proof = get_object_or_404(
        OwnershipProof.objects.select_related("scope__organization"),
        pk=proof_id,
        method=OwnershipProof.Method.ATTESTATION,
    )
    form = AttestationDecisionForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Choose a decision and explain it.")
        return redirect("staff:attestations")
    try:
        if form.cleaned_data["decision"] == "approve":
            verification.attest(
                proof,
                attester=request.user,
                justification=form.cleaned_data["justification"],
                request=request,
            )
            messages.success(request, f"Attested {proof.scope.value}.")
        else:
            verification.reject_attestation(
                proof,
                reviewer=request.user,
                reason=form.cleaned_data["justification"],
                request=request,
            )
            messages.success(request, f"Rejected the request for {proof.scope.value}.")
    except PermissionDenied:
        messages.error(request, "You cannot decide on a request you made yourself.")
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    return redirect("staff:attestations")
