"""The organization sidebar: the sections of the platform, grouped by what people do with them.

It is built only from ``request.organization``, which the tenant decorator sets after checking
membership, so a page for an organization the person does not belong to never shows its menu.
"""

from __future__ import annotations

from django.urls import reverse

# (group, [(label, url name, namespace, url names that belong to the item; empty means all)])
SECTIONS = (
    ("", (("Overview", "orgs:dashboard", "orgs", ()),)),
    (
        "Exposure",
        (
            ("Scopes", "scopes:list", "scopes", ()),
            ("Attack surface", "inventory:surface", "inventory", ("surface", "discover")),
            ("Changes", "monitoring:changes", "monitoring", ()),
            ("Services", "inventory:assets", "inventory", ("assets", "asset", "asset_update")),
            ("Imports", "inventory:imports", "inventory", ("imports", "import_upload", "batch")),
        ),
    ),
    (
        "Testing",
        (
            ("Posture", "posture:overview", "posture", ()),
            ("Active testing", "validation:overview", "validation", ()),
            ("Detection drills", "drills:overview", "drills", ()),
        ),
    ),
    (
        "Response",
        (
            ("Findings", "remediation:list", "remediation", ()),
            ("Notices", "notices:list", "notices", ()),
            ("Detection rules", "detection:overview", "detection", ()),
            ("Decoys", "intel:overview", "intel", ()),
        ),
    ),
    (
        "Reporting",
        (
            (
                "Report",
                "reports:executive",
                "reports",
                ("executive", "findings_csv", "checks_csv", "json", "evidence"),
            ),
            ("Audit log", "reports:audit", "reports", ("audit",)),
            ("Metrics", "metrics:organization", "metrics", ()),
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
        menu.append({"group": group, "links": links})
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
