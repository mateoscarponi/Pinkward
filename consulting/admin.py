from django.contrib import admin

from core.audit import record

from . import services
from .models import Consultant, Grant


@admin.register(Consultant)
class ConsultantAdmin(admin.ModelAdmin):
    """The instance operator marks an account as a consultant. That alone opens nothing: each
    organization's administrators decide whether to let it in (ADR 0019)."""

    list_display = ("user", "firm", "is_active", "created_at")
    list_filter = ("is_active",)
    search_fields = ("user__username", "user__email", "firm")
    autocomplete_fields = ("user",)

    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        if not obj.is_active:  # closed: every grant ends now, in each organization's record
            services.close_consultant(obj, by=request.user)
        record(
            "consulting.consultant_saved",
            request=request,
            target=obj,
            consultant=obj.user.username,
            firm=obj.firm,
            is_active=obj.is_active,
            created=not change,
        )


@admin.register(Grant)
class GrantAdmin(admin.ModelAdmin):
    """Read only: grants are given, changed and ended by the organization's administrators, on
    its Consultants page, so that each step is in its activity record."""

    list_display = ("organization", "consultant", "level", "ends_on", "granted_at", "ended_at")
    list_filter = ("level", "end_reason")
    search_fields = ("organization__name", "consultant__user__username", "consultant__firm")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
