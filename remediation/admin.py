from django.contrib import admin

from .models import Finding, PlanStep


class PlanStepInline(admin.TabularInline):
    model = PlanStep
    extra = 0
    fields = ("order", "title", "done", "done_by", "done_at")
    readonly_fields = fields


@admin.register(Finding)
class FindingAdmin(admin.ModelAdmin):
    list_display = ("title", "asset", "organization", "priority", "status", "first_seen")
    list_filter = ("priority", "status")
    search_fields = ("title", "asset__ip", "organization__name")
    readonly_fields = ("decision", "cves", "score", "priority_rank")
    inlines = [PlanStepInline]
