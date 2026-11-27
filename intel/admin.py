from django.contrib import admin

from .models import DecoyEvent


@admin.register(DecoyEvent)
class DecoyEventAdmin(admin.ModelAdmin):
    list_display = ("occurred_at", "organization", "src_ip", "protocol", "event_type", "sensor")
    list_filter = ("protocol", "event_type")
    search_fields = ("src_ip", "sensor", "organization__name")
