from django.contrib import admin

from .models import CveContext, EpssScore, KevEntry, SyncRun


@admin.register(KevEntry)
class KevEntryAdmin(admin.ModelAdmin):
    list_display = ("cve_id", "vendor_project", "product", "date_added", "due_date")
    search_fields = ("cve_id", "vendor_project", "product")


@admin.register(CveContext)
class CveContextAdmin(admin.ModelAdmin):
    list_display = ("cve_id", "exploitation", "automatable", "total_impact", "fetched_at")
    search_fields = ("cve_id",)


@admin.register(EpssScore)
class EpssScoreAdmin(admin.ModelAdmin):
    list_display = ("cve_id", "epss", "percentile", "score_date")
    search_fields = ("cve_id",)


@admin.register(SyncRun)
class SyncRunAdmin(admin.ModelAdmin):
    list_display = ("source", "started_at", "ok", "records", "detail")
    list_filter = ("source", "ok")
