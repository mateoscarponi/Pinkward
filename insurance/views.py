"""Insurance and questionnaires: the questions, and the answers only a person can give."""

from __future__ import annotations

from django.contrib import messages
from django.http import Http404
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_http_methods

from core.audit import record
from orgs.access import org_member_required
from orgs.models import Membership

from . import services
from .forms import DeclarationForm
from .models import Declaration
from .questions import BY_ID

ADMIN = Membership.Role.ADMIN


@require_GET
@org_member_required()
def overview(request):
    organization = request.organization
    return render(
        request,
        "insurance/overview.html",
        {
            "organization": organization,
            "rows": services.rows(organization),
            "about": services.ABOUT,
            "now": timezone.now(),
            "can_answer": request.membership.has_role(ADMIN),
        },
    )


@require_http_methods(["GET", "POST"])
@org_member_required(ADMIN)  # a consultant's grant never reaches this role (ADR 0019)
def answer(request):
    organization = request.organization
    question = BY_ID.get(request.GET.get("question", ""))
    if question is None:
        raise Http404("No such question.")
    said = Declaration.objects.filter(organization=organization, question=question.id).first()
    form = DeclarationForm(
        request.POST or None,
        instance=said or Declaration(organization=organization, question=question.id),
    )
    if request.method == "POST" and form.is_valid():
        said = form.save(commit=False)
        said.said_by = request.user
        said.said_on = timezone.localdate()
        said.save()
        record(
            "insurance.declared",
            request=request,
            organization=organization,
            target=said,
            question=said.question,
            answer=said.answer,
            look_again_on=said.look_again_on,
        )
        messages.success(request, "Saved, with your name and today's date.")
        return redirect("insurance:overview", organization.slug)
    return render(
        request,
        "insurance/answer.html",
        {"organization": organization, "question": question, "form": form},
    )
