"""What AI assistants say about the organization: the questions, the answers people paste, and
what to do about the wrong ones."""

from django.contrib import messages
from django.core.exceptions import ValidationError
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_POST

from core.audit import record
from lookalikes.services import brands
from orgs.access import org_member_required
from orgs.models import Membership

from . import services
from .models import BrandAnswer, BrandFact

ANALYST = Membership.Role.ANALYST


@require_GET
@org_member_required()
def overview(request):
    organization = request.organization
    places = services.places(organization)
    asked = dict(services.questions(organization))
    everything = BrandAnswer.objects.filter(organization=organization)
    answers = list(everything[:30])
    for answer in answers:
        answer.question_text = asked.get(answer.question, answer.question)
    return render(
        request,
        "brandaudit/overview.html",
        {
            "organization": organization,
            "questions": list(asked.items()),
            "wrong": [p for p in places if p.verdict not in ("ours", "known")],
            "answers": answers,
            "total": everything.count(),
            "facts": BrandFact.objects.filter(organization=organization),
            "brands": [brand.domain for brand, _ in brands(organization)],
            "can_edit": request.membership.has_role(ANALYST),
        },
    )


def _back(request):
    return redirect("brandaudit:overview", request.organization.slug)


@require_POST
@org_member_required(ANALYST)
def answer_add(request):
    try:
        answer = services.add_answer(
            request.organization,
            question=request.POST.get("question", ""),
            assistant=request.POST.get("assistant", ""),
            text=request.POST.get("answer", ""),
            user=request.user,
            request=request,
        )
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    else:
        messages.success(
            request,
            f"Read. Addresses and phone numbers in it: {answer.claims.count()}. The text itself "
            "was not kept.",
        )
    return _back(request)


@require_POST
@org_member_required(ANALYST)
def answer_delete(request, answer_id):
    answer = get_object_or_404(BrandAnswer, organization=request.organization, pk=answer_id)
    record(
        "brandaudit.answer_deleted",
        request=request,
        organization=request.organization,
        target=answer,
    )
    answer.delete()
    return _back(request)


@require_POST
@org_member_required(ANALYST)
def fact_add(request):
    try:
        fact = services.declare(
            request.organization,
            kind=request.POST.get("kind", ""),
            value=request.POST.get("value", ""),
            user=request.user,
            request=request,
        )
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    else:
        messages.success(request, f"{fact.value} counts as yours from now on.")
    return _back(request)


@require_POST
@org_member_required(ANALYST)
def fact_delete(request, fact_id):
    fact = get_object_or_404(BrandFact, organization=request.organization, pk=fact_id)
    record(
        "brandaudit.fact_removed",
        request=request,
        organization=request.organization,
        target=fact,
        value=fact.value,
    )
    fact.delete()
    return _back(request)


@require_POST
@org_member_required(ANALYST)
def watch(request):
    try:
        lookalike = services.watch(
            request.organization,
            request.POST.get("domain", ""),
            user=request.user,
            request=request,
        )
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
        return _back(request)
    return redirect("lookalikes:detail", request.organization.slug, lookalike.pk)
