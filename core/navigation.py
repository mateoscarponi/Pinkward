"""The organization sidebar: the sections of the platform, grouped by what people do with them.

It is built only from ``request.organization``, which the tenant decorator sets after checking
membership, so a page for an organization the person does not belong to never shows its menu.
"""

from __future__ import annotations

from django.urls import reverse

# The items of the unnamed group other than Home close the menu, under this heading.
PEOPLE = "People and sign-in"

# (group, [(label, url name, namespace, url names that belong to the item; empty means all)])
SECTIONS = (
    (
        "",
        (
            ("Home", "orgs:dashboard", "orgs", ()),
            # Members only: these two are never shown to a consultant (ADR 0019, 0032).
            ("Consultants", "consulting:grants", "consulting", ()),
            ("Help programs", "programs:overview", "programs", ()),
            ("Signing in", "signin:overview", "signin", ()),
            ("Passes for programs", "api:overview", "api", ()),
        ),
    ),
    (
        "What is exposed",
        (
            ("My domains and networks", "scopes:list", "scopes", ()),
            ("Find my networks", "networks:list", "networks", ()),
            ("What the internet sees", "inventory:surface", "inventory", ("surface", "discover")),
            ("What changed", "monitoring:changes", "monitoring", ()),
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
        "Your name and keys",
        (
            ("Look-alike domains", "lookalikes:list", "lookalikes", ()),
            ("What AI assistants say", "brandaudit:overview", "brandaudit", ()),
            ("Your web pages", "pages:overview", "pages", ()),
            ("Mail in your name", "dmarc:overview", "dmarc", ()),
            ("Package names", "packages:overview", "packages", ()),
            ("Keys left in code", "reposecrets:overview", "reposecrets", ()),
            ("Leaked passwords", "leaks:overview", "leaks", ()),
        ),
    ),
    (
        "Safety checks",
        (
            ("Security settings", "posture:overview", "posture", ("overview", "run")),
            ("Certificates", "posture:certificates", "posture", ("certificates",)),
            ("Safe tests", "validation:overview", "validation", ()),
            ("Ask before touching", "gate:overview", "gate", ()),
            ("Alarm drills", "drills:overview", "drills", ()),
            ("Call back to check", "callbacks:overview", "callbacks", ()),
        ),
    ),
    (
        "Fix it",
        (
            ("Problems to fix", "remediation:list", "remediation", ()),
            ("Attack paths", "attack_paths:map", "attack_paths", ("map", "node")),
            ("Ransomware doors", "attack_paths:doors", "attack_paths", ("doors",)),
            ("Remediation assistant", "assistant:overview", "assistant", ()),
            ("Tickets and chat", "integrations:overview", "integrations", ()),
            ("Reports from outside", "disclosure:overview", "disclosure", ()),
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
            ("Receipts of fixes", "receipts:overview", "receipts", ()),
            ("Insurance and questionnaires", "insurance:overview", "insurance", ()),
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
    from consulting.access import consultant_grant

    as_consultant = consultant_grant(request) is not None
    menu = []
    for group, items in SECTIONS:
        links = []
        for label, name, item_namespace, url_names in items:
            if as_consultant and item_namespace in ("consulting", "programs"):
                continue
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
    home = menu[0]
    menu.append({"group": PEOPLE, "links": home["links"][1:]})
    home["links"] = home["links"][:1]
    for section in menu:
        section["open"] = any(link["current"] for link in section["links"])
        section["counts"] = any(link["key"] == "remediation" for link in section["links"])
    return menu


def open_findings(request) -> int | None:
    organization = getattr(request, "organization", None)
    if organization is None:
        return None
    from remediation.models import Finding
    from remediation.views import visible_findings

    return visible_findings(organization).filter(status__in=Finding.ACTIVE_STATUSES).count()


def my_organizations(request):
    """The person's organizations, for the switcher: those they belong to, then those a grant
    lets them advise (ADR 0019). Evaluated only if a page shows it."""
    from consulting.services import active_grants

    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return []
    mine = [
        membership.organization
        for membership in user.memberships.select_related("organization").order_by(
            "organization__name"
        )
    ]
    known = {organization.pk for organization in mine}
    for grant in active_grants(user):
        if grant.organization.pk not in known:
            grant.organization.via_grant = True
            mine.append(grant.organization)
    return mine


def is_consultant(request) -> bool:
    """Whether the header shows the portfolio link. Evaluated only if a page asks."""
    from consulting.services import consultant_for

    return consultant_for(getattr(request, "user", None)) is not None


def runs_programs(request) -> bool:
    """Whether the header shows the programs link. Evaluated only if a page asks."""
    from programs.services import programs_of

    return programs_of(request.user).exists()
