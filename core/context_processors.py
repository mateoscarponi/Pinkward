from django.conf import settings

from . import local_mode, navigation, project, tutorial


def platform(request):
    context = {
        "platform_name": settings.PLATFORM_NAME,
        "local_mode": settings.LOCAL_MODE,
        "tutorial_url": settings.TUTORIAL_URL,
        # The Tutorial button opens the lesson of the screen being shown.
        "tutorial_link": lambda: tutorial.tutorial_link(request),
        "project_url": project.project_url(),
        "repository_url": project.repository_url(),
        "org_menu": navigation.organization_menu(request),
        "open_findings_count": navigation.open_findings(request),
        # Called by the template only where the switcher is shown.
        "my_organizations": lambda: navigation.my_organizations(request),
        "runs_programs": lambda: navigation.runs_programs(request),
        "is_consultant": lambda: navigation.is_consultant(request),
    }
    if settings.LOCAL_MODE:
        context["local_switch_to"] = local_mode.switch_targets(getattr(request, "user", None))
    return context
