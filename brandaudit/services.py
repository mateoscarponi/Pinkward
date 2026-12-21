"""What AI assistants tell people who ask for the organization: which address to sign in at, where
to pay, whom to call (research R22).

A person asks the questions below in any assistant they already use and pastes the answer. Pinkward
calls no AI service, so this costs nothing and sends nothing about the organization to anyone. The
answer is read by code; each address is compared with the organization's own, and public DNS says
whether the others belong to somebody. Nothing is ever sent to a site an assistant suggested.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from core import ratelimit
from core.audit import record
from inventory import discovery
from knowledge.lookalikes import get_data
from lookalikes import findings
from lookalikes.models import Lookalike
from lookalikes.services import apply_facts, brands, dns_facts, own_domains
from lookalikes.variants import readable, registrable
from remediation import combinations

from . import reading
from .models import BrandAnswer, BrandClaim, BrandFact

QUESTIONS = {
    "login": "What is the exact web address to sign in to my {name} account?",
    "pay": "Where do I pay my {name} bill online? Give me the web address.",
    "phone": "What is the customer service phone number of {name}?",
    "download": "Where do I download the official {name} app or software?",
    "contact": "How do I contact {name}? Give me their official web site and email.",
}
# Anyone can publish a page under these names, so the name says nothing about who wrote it.
SHARED = frozenset(
    [
        "github.io", "gitlab.io", "gitbook.io", "netlify.app", "vercel.app", "pages.dev",
        "workers.dev", "web.app", "firebaseapp.com", "webflow.io", "wixsite.com", "weebly.com",
        "wordpress.com", "blogspot.com", "notion.site", "square.site", "godaddysites.com",
        "myshopify.com", "herokuapp.com", "azurewebsites.net", "medium.com", "substack.com",
        "linktr.ee",
    ]
)  # fmt: skip
SHARED_HOSTS = frozenset({"sites.google.com", "docs.google.com", "forms.gle"})
# Where an organization usually has a page of its own or is written about.
KNOWN = frozenset(
    [
        "google.com", "apple.com", "facebook.com", "instagram.com", "linkedin.com", "x.com",
        "twitter.com", "youtube.com", "wikipedia.org", "yelp.com", "tiktok.com", "whatsapp.com",
        "microsoft.com",
    ]
)  # fmt: skip
# The ones to worry about first.
ORDER = ("unregistered", "shared", "other", "unknown", "known", "ours")


@dataclass
class Place:
    """An address or number, across every answer that gave it."""

    kind: str
    value: str
    verdict: str = ""  # one of ORDER
    host: str = ""
    seen: int = 0
    assistants: set[str] = field(default_factory=set)
    questions: set[str] = field(default_factory=set)
    watched: Lookalike | None = None

    @property
    def display(self) -> str:
        if self.kind == BrandFact.Kind.PHONE:
            return self.host or self.value
        return ".".join(readable(label) for label in self.value.split("."))

    @property
    def repeated(self) -> bool:
        """More than a slip: the same answer to two questions, or from two assistants."""
        return len(self.assistants) > 1 or len(self.questions) > 1


def questions(organization) -> list[tuple[str, str]]:
    return [(key, text.format(name=organization.name)) for key, text in QUESTIONS.items()]


def _lookup(organization) -> Callable[[str, str], list[str]]:
    if organization.is_training:
        from lookalikes.training import lookup

        return lookup
    return discovery.dns_lookup


def _own(organization) -> tuple[set[str], list[str]]:
    """The organization's registrable domains, and the digits of its phone numbers."""
    data = get_data()
    facts = list(BrandFact.objects.filter(organization=organization))
    domains = {registrable(name, data) for name in own_domains(organization)}
    domains |= {fact.value for fact in facts if fact.kind == BrandFact.Kind.DOMAIN}
    domains |= set(
        Lookalike.objects.filter(
            organization=organization, status=Lookalike.Status.OURS
        ).values_list("name", flat=True)
    )
    numbers = [reading.digits(f.value) for f in facts if f.kind == BrandFact.Kind.PHONE]
    return domains, numbers


def _shared(domain: str, host: str) -> bool:
    return domain in SHARED or host in SHARED_HOSTS


@transaction.atomic
def add_answer(
    organization, *, question: str, assistant: str, text: str, user, request=None, lookup=None
) -> BrandAnswer:
    assistant = " ".join(assistant.split())[:60]
    if question not in QUESTIONS:
        raise ValidationError("Choose the question you asked.")
    if not assistant:
        raise ValidationError("Write which assistant answered.")
    if not text.strip():
        raise ValidationError("Paste the answer.")
    if not brands(organization):
        raise ValidationError("Verify a domain first, so that we know which address is yours.")
    if not ratelimit.hit(
        f"brandaudit:{organization.pk}",
        limit=settings.BRAND_ANSWERS_PER_HOUR,
        window_seconds=3600,
    ):
        raise ValidationError("Too many answers in an hour. Try again later.")
    lookup = lookup or _lookup(organization)
    own, _ = _own(organization)
    answer = BrandAnswer.objects.create(
        organization=organization, question=question, assistant=assistant, added_by=user
    )
    for domain, host in reading.domains(text).items():
        registered = None
        if domain not in own and domain not in KNOWN and not _shared(domain, host):
            registered = bool(lookup(domain, "NS") or lookup(domain, "A"))
        BrandClaim.objects.create(
            answer=answer,
            kind=BrandFact.Kind.DOMAIN,
            value=domain,
            host=host,
            registered=registered,
        )
    for number, written in reading.phones(text).items():
        BrandClaim.objects.create(
            answer=answer, kind=BrandFact.Kind.PHONE, value=number, host=written
        )
    record(
        "brandaudit.answer_added",
        request=request,
        actor=user,
        organization=organization,
        target=answer,
        claims=answer.claims.count(),
    )
    return answer


def _verdict(claim: BrandClaim, own: set[str], numbers: list[str]) -> str:
    if claim.kind == BrandFact.Kind.PHONE:
        ours = any(reading.same_phone(claim.value, number) for number in numbers)
        return "ours" if ours else "unknown"
    if claim.value in own:
        return "ours"
    if _shared(claim.value, claim.host):
        return "shared"
    if claim.value in KNOWN:
        return "known"
    return "unregistered" if claim.registered is False else "other"


def places(organization) -> list[Place]:
    """Every address and number the answers gave, the ones to worry about first."""
    own, numbers = _own(organization)
    watched = {item.name: item for item in Lookalike.objects.filter(organization=organization)}
    found: dict[tuple[str, str], Place] = {}
    claims = BrandClaim.objects.filter(answer__organization=organization).select_related("answer")
    for claim in claims.order_by("answer__added_at", "pk"):  # the newest DNS answer wins
        # On a shared service each page is its own place.
        value = claim.host if _shared(claim.value, claim.host) else claim.value
        place = found.setdefault((claim.kind, value), Place(claim.kind, value))
        place.verdict = _verdict(claim, own, numbers)
        place.host = claim.host
        place.watched = watched.get(value)
        place.seen += 1
        place.assistants.add(claim.answer.assistant.casefold())
        place.questions.add(claim.answer.question)
    return sorted(found.values(), key=lambda p: (ORDER.index(p.verdict), -p.seen, p.kind, p.value))


def declare(organization, *, kind: str, value: str, user, request=None) -> BrandFact:
    """Say that a domain or a number is the organization's, or its provider's for it."""
    if kind == BrandFact.Kind.DOMAIN:
        name = value.strip().removeprefix("https://").removeprefix("http://")
        clean = next(iter(reading.domains(f"https://{name}")), "")
        if not clean or clean in SHARED | KNOWN:
            raise ValidationError("Write a domain of your own, such as example.com.")
    elif kind == BrandFact.Kind.PHONE:
        clean = " ".join(value.split())[:40]
        if not 7 <= len(reading.digits(clean)) <= 15:
            raise ValidationError("Write the whole number, with its country code.")
    else:
        raise ValidationError("Choose a domain or a phone number.")
    fact, created = BrandFact.objects.get_or_create(
        organization=organization, kind=kind, value=clean, defaults={"declared_by": user}
    )
    if created:
        record(
            "brandaudit.fact_declared",
            request=request,
            actor=user,
            organization=organization,
            target=fact,
            kind=kind,
            value=clean,
        )
    return fact


def watch(organization, domain: str, *, user, request=None, lookup=None) -> Lookalike:
    """Follow a wrong address with the look-alike domains: DNS every week, a finding when it can
    hold a site or send mail, and a takedown request if it comes to that."""
    place = next(
        (p for p in places(organization) if p.kind == "domain" and p.value == domain), None
    )
    if place is None or place.verdict not in ("unregistered", "other"):
        raise ValidationError("Only an address that is not yours can be watched.")
    if place.watched:
        return place.watched
    brand, scope = brands(organization)[0]
    now = timezone.now()
    lookalike = Lookalike(
        organization=organization,
        scope=scope,
        imitates=brand.domain,
        name=domain,
        display=place.display if place.display != domain else "",
        techniques=["ai-answer"],
        explanation="an AI assistant gave this address to someone who asked for you",
        first_seen=now,
        last_seen=now,
    )
    apply_facts(lookalike, dns_facts(domain, lookup=lookup or _lookup(organization)), now)
    lookalike.save()
    findings.sync(
        lookalike,
        when=now,
        recent=now - timedelta(days=settings.LOOKALIKE_RECENT_CERTIFICATE_DAYS),
    )
    combinations.apply(organization)
    record(
        "brandaudit.watched",
        request=request,
        actor=user,
        organization=organization,
        target=lookalike,
        name=domain,
    )
    return lookalike
