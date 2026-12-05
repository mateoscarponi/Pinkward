"""The assistant's card on a finding's page (ADR 0013)."""

from django import template
from django.utils.html import conditional_escape, escape
from django.utils.safestring import mark_safe

from orgs.models import Membership

from .. import plain, providers, services
from ..models import Draft

register = template.Library()


@register.inclusion_tag("assistant/_card.html", takes_context=True)
def assistant_card(context, finding):
    request = context["request"]
    organization = request.organization
    current = services.settings_for(organization)
    draft = services.latest(finding)
    analyst = request.membership.has_role(Membership.Role.ANALYST)
    pending = draft is not None and draft.status == Draft.Status.PENDING
    return {
        "organization": organization,
        "finding": finding,
        "settings": current,
        "state": providers.availability()[current.provider] if current.enabled else None,
        "draft": draft,
        "pending": pending,
        "can_request": analyst and current.enabled and not pending,
        "can_review": analyst,
        "can_admin": request.membership.has_role(Membership.Role.ADMIN),
        "csrf_token": context.get("csrf_token"),
    }


@register.filter(needs_autoescape=True)
def explain_acronyms(text, autoescape=True):
    """``text``, escaped, with the first use of each known acronym explained (``<abbr>``)."""
    seen = set()

    def wrap(match):
        word = match.group(1)
        if word in seen:
            return match.group(0)
        seen.add(word)
        return f'<abbr title="{escape(plain.ACRONYMS[word])}">{match.group(0)}</abbr>'

    escaped = conditional_escape(text) if autoescape else str(text)
    return mark_safe(plain.PATTERN.sub(wrap, str(escaped)))  # noqa: S308 (escaped above)


@register.simple_tag
def assistant_refresh(finding):
    """Reload the page every few seconds while a model writes a draft about ``finding``."""
    if finding.assistant_drafts.filter(status=Draft.Status.PENDING).exists():
        return mark_safe('<meta http-equiv="refresh" content="5">')
    return ""
