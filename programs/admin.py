from django.contrib import admin

from core.audit import record

from . import services
from .models import Participation, Program


@admin.register(Program)
class ProgramAdmin(admin.ModelAdmin):
    """The instance operator creates a program and names who runs it. That adds nobody to it:
    each organization joins from its own page (ADR 0032)."""

    list_display = ("name", "run_by", "is_active", "is_training", "created_at")
    list_filter = ("is_active",)
    search_fields = ("name", "run_by")
    autocomplete_fields = ("staff",)

    def get_readonly_fields(self, request, obj=None):
        return ("is_training",) if obj else ()

    def has_delete_permission(self, request, obj=None):
        return False  # closing it tells each organization; deleting it would not

    def save_related(self, request, form, formsets, change):
        super().save_related(request, form, formsets, change)
        program = form.instance
        if not program.is_active:
            services.close_program(program, by=request.user)
        record(
            "programs.program_saved",
            request=request,
            target=program,
            program=program.name,
            run_by=program.run_by,
            is_active=program.is_active,
            staff=sorted(program.staff.values_list("username", flat=True)),
            created=not change,
        )


@admin.register(Participation)
class ParticipationAdmin(admin.ModelAdmin):
    """Read only: organizations join and leave on their own page, so each step is recorded."""

    list_display = ("organization", "program", "show_name", "ends_on", "joined_at", "ended_at")
    list_filter = ("program", "end_reason")
    search_fields = ("organization__name", "program__name")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
