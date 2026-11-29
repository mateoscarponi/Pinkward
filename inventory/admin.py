from django.contrib import admin

from .models import Asset, ImportBatch, Observation


@admin.register(ImportBatch)
class ImportBatchAdmin(admin.ModelAdmin):
    list_display = ("organization", "source", "created_at", "rows_accepted", "rows_out_of_scope")
    list_filter = ("source",)
    readonly_fields = [field.name for field in ImportBatch._meta.fields]


@admin.register(Asset)
class AssetAdmin(admin.ModelAdmin):
    list_display = ("ip", "port", "transport", "organization", "fingerprint_id", "last_seen")
    list_filter = ("transport", "is_decoy", "criticality")
    search_fields = ("ip", "hostname", "organization__name")


@admin.register(Observation)
class ObservationAdmin(admin.ModelAdmin):
    list_display = ("asset", "observed_at", "source")
    list_filter = ("source",)
    readonly_fields = [field.name for field in Observation._meta.fields]
