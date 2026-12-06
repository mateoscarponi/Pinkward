"""The organization sidebar: the sections of the platform, grouped by what people do with them.

It is built only from ``request.organization``, which the tenant decorator sets after checking
membership, so a page for an organization the person does not belong to never shows its menu.
"""

from __future__ import annotations

from django.urls import reverse

# Each group has a tone (docs/colors.md) that colours its heading and marker in the sidebar.
TONES = {
    "": "accent",
    "What is exposed": "blue",
    "Safety checks": "amber",
    "Fix it": "red",
    "Prove it": "green",
}

# (group, [(label, url name, namespace, url names that belong to the item; empty means all)])
SECTIONS = (
    ("", (("Home", "orgs:dashboard", "orgs", ()),)),
    (
        "What is exposed",
        (
            ("My domains and networks", "scopes:list", "scopes", ()),
            ("Find my networks", "networks:list", "networks", ()),
            ("What the internet sees", "inventory:surface", "inventory", ("surface", "discover")),
            ("What changed", "monitoring:changes", "monitoring", ()),
            ("Look-alike domains", "lookalikes:list", "lookalikes", ()),
            ("Cloud accounts", "cloud:overview", "cloud", ()),
            ("Vendor access", "vendors:overview", "vendors", ()),
            ("Open services", "inventory:assets", "inventory", ("assets", "asset", "asset_update")),
            (
                "Upload data",
                "inventory:imports",
                "inventory",
                ("imports", "import_upload", "batch"),
            ),
        ),
    ),
    (
        "Safety checks",
        (
            ("Security settings", "posture:overview", "posture", ()),
            ("Mail in your name", "dmarc:overview", "dmarc", ()),
            ("Safe tests", "validation:overview", "validation", ()),
            ("Alarm drills", "drills:overview", "drills", ()),
        ),
    ),
    (
        "Fix it",
        (
            ("Problems to fix", "remediation:list", "remediation", ()),
            ("Attack paths", "attack_paths:map", "attack_paths", ()),
            ("Remediation assistant", "assistant:overview", "assistant", ()),
            ("Tickets and chat", "integrations:overview", "integrations", ()),
            ("Warnings sent", "notices:list", "notices", ()),
            ("Alarm rules", "detection:overview", "detection", ()),
            ("Traps for attackers", "intel:overview", "intel", ()),
        ),
    ),
    (
        "Prove it",
        (
            (
                "Summary report",
                "reports:executive",
                "reports",
                ("executive", "findings_csv", "checks_csv", "json", "evidence"),
            ),
            ("Activity record", "reports:audit", "reports", ("audit",)),
            ("Numbers over time", "metrics:organization", "metrics", ()),
        ),
    ),
)


def organization_menu(request) -> list[dict]:
    organization = getattr(request, "organization", None)
    if organization is None:
        return []
    match = getattr(request, "resolver_match", None)
    namespace = match.namespace if match else ""
    url_name = match.url_name if match else ""
    menu = []
    for group, items in SECTIONS:
        links = []
        for label, name, item_namespace, url_names in items:
            current = namespace == item_namespace and (not url_names or url_name in url_names)
            links.append(
                {
                    "label": label,
                    "url": reverse(name, args=[organization.slug]),
                    "current": current,
                    "key": name.split(":")[0],
                }
            )
        menu.append({"group": group, "tone": TONES.get(group, "accent"), "links": links})
    return menu


def open_findings(request) -> int | None:
    organization = getattr(request, "organization", None)
    if organization is None:
        return None
    from remediation.models import Finding
    from remediation.views import visible_findings

    return visible_findings(organization).filter(status__in=Finding.ACTIVE_STATUSES).count()


def my_organizations(request):
    """The person's organizations, for the switcher. Evaluated only if a page shows it."""
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return []
    return [
        membership.organization
        for membership in user.memberships.select_related("organization").order_by(
            "organization__name"
        )
    ]
