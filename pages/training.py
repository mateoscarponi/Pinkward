"""Two pages of the logistics training scenario, read twice, a week apart, from recordings.

The recordings go through the same code as a real page and nothing is sent: `example.com` is a real
site, so the training organization's pages are never asked for.
"""

from __future__ import annotations

from datetime import timedelta

from django.utils import timezone

from .models import PageItem, WatchedPage
from .reader import LIKE_SEARCH, Reading, Visit

HOME = """<!doctype html><html lang="en"><head><title>Saltmarsh Logistics</title>
<script async src="https://stats.example.net/count.js"></script></head>
<body><h1>Freight across the bay</h1><p>We move pallets between the port and the inland depots
every working day, with live tracking, cold storage and customs papers included in the price.</p>
<a href="https://shop.example.com/">Book a shipment</a>{more}</body></html>"""
CHECKOUT = """<!doctype html><html lang="en"><head><title>Pay for a shipment</title>
<script src="https://pay.example.net/v3/fields.js"
 integrity="sha384-dHJhaW5pbmctZXhhbXBsZS1oYXNoLW5vdC1yZWFs" crossorigin="anonymous"></script>
<script src="/js/cart.js"></script>{more}</head>
<body><h1>Pay for your shipment</h1><p>Enter the card details.</p></body></html>"""
SPAM_LINKS = (
    '<div style="position:absolute;left:-9999px"><a href="https://lucky.example.org/">'
    "best online casino</a></div>"
)
NEW_SCRIPT = '<script src="https://cdn.example.org/widgets/chat.js"></script>'


def _look(page: WatchedPage, visit: Visit, *, today: bool) -> Reading:
    if page.host == "shop.example.com":
        html = CHECKOUT.replace("{more}", NEW_SCRIPT if today else "")
    elif page.host == "www.example.com":
        # Only the visit like a search engine's gets the links: that is how it goes unnoticed.
        html = HOME.replace("{more}", SPAM_LINKS if today and visit is LIKE_SEARCH else "")
    else:
        return Reading(visit, problem="This page is not in the training recordings.")
    return Reading(visit, f"https://{page}", html, complete=True)


def look_today(page: WatchedPage, visit: Visit) -> Reading:
    return _look(page, visit, today=True)


def look_last_week(page: WatchedPage, visit: Visit) -> Reading:
    return _look(page, visit, today=False)


def record_training_pages(organization, user) -> bool:
    """Once. Returns False if it already ran."""
    from . import chatbots, services

    if WatchedPage.objects.filter(organization=organization).exists():
        return False
    now = timezone.now()
    last_week = now - timedelta(days=7)
    is_ours = services.inside(services.proven_domains(organization))
    for address, payments, reason in (
        ("www.example.com", False, "Counts the visits of the site."),
        ("shop.example.com/checkout", True, "The form of the payment company and our own cart."),
    ):
        page = services.add_page(organization, address=address, takes_payments=payments, user=user)
        services.read_page(page, look_last_week, is_ours, when=last_week)
        services.decide(
            page,
            item_ids=[str(pk) for pk in page.items.values_list("pk", flat=True)],
            decision=PageItem.Decision.OURS,
            owner="Web team",
            reason=reason,
            user=user,
            when=last_week,
        )
        services.read_page(page, look_today, is_ours, when=now)
    # The one in the shop waits for its answers; this one a person wrote down and went through.
    chatbots.check(
        chatbots.add(organization, name="Track my shipment", user=user),
        owner="Customer service",
        vendor=None,
        answers={"reads": "yes", "private": "no", "acts": "yes", "tells": "yes"},
        user=user,
    )
    return True
