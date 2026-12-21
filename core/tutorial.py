"""Where the header's Tutorial button lands: the tutorial's lesson for the screen being shown.

The tutorial (``tutorial/``) teaches every screen of the menu. The button opens
``TUTORIAL_URL#/l/<lesson>``; a screen without its own lesson opens the tutorial's start page.
``tests/test_tutorial.py`` checks that every lesson named here exists in the tutorial's content.
"""

from __future__ import annotations

from django.conf import settings

# namespace -> lesson, for screens whose whole namespace is one lesson.
BY_NAMESPACE = {
    "scopes": "scopes",
    "networks": "networks",
    "monitoring": "changes",
    "lookalikes": "lookalikes",
    "cloud": "cloud",
    "vendors": "vendors",
    "posture": "posture",
    "dmarc": "mail",
    "validation": "testing",
    "drills": "drills",
    "remediation": "problems",
    "attack_paths": "paths",
    "assistant": "assistant",
    "integrations": "tickets",
    "notices": "notices",
    "detection": "alarms",
    "intel": "traps",
    "metrics": "metrics",
    "consulting": "consultants",
    "programs": "programs",
    "program_staff": "programs",
    "signin": "signin",
    "api": "signin",
    "gate": "askfirst",
    "callbacks": "askfirst",
    "brandaudit": "names",
    "pages": "names",
    "packages": "names",
    "reposecrets": "names",
    "leaks": "names",
    "disclosure": "doors",
    "receipts": "receipts",
    "insurance": "receipts",
    "staff": "scopes",
}

# (namespace, url name) -> lesson, where one namespace holds several screens.
BY_NAME = {
    ("", "portfolio"): "portfolio",
    ("", "mfa_index"): "signin",
    ("orgs", "list"): "welcome",
    ("orgs", "dashboard"): "home",
    ("inventory", "surface"): "surface",
    ("inventory", "discover"): "surface",
    ("inventory", "assets"): "services",
    ("inventory", "asset"): "services",
    ("inventory", "asset_update"): "services",
    ("inventory", "imports"): "upload",
    ("inventory", "import_upload"): "upload",
    ("inventory", "batch"): "upload",
    ("reports", "audit"): "audit",
    ("posture", "certificates"): "certificates",
    ("attack_paths", "doors"): "doors",
}

DEFAULT_REPORT_LESSON = "report"


def lesson_for(namespace: str, url_name: str) -> str:
    """The tutorial lesson that teaches a screen, or "" for the tutorial's start page."""
    lesson = BY_NAME.get((namespace, url_name))
    if lesson:
        return lesson
    if namespace == "reports":
        return DEFAULT_REPORT_LESSON
    return BY_NAMESPACE.get(namespace, "")


def tutorial_link(request) -> str:
    """The Tutorial button's address for this page, or "" when no tutorial is configured."""
    base = settings.TUTORIAL_URL
    if not base:
        return ""
    match = getattr(request, "resolver_match", None)
    lesson = lesson_for(match.namespace, match.url_name) if match else ""
    return f"{base}#/l/{lesson}" if lesson else base


def lessons() -> set[str]:
    """Every lesson this module can open (for the tests)."""
    return set(BY_NAMESPACE.values()) | set(BY_NAME.values()) | {DEFAULT_REPORT_LESSON}
