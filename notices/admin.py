from django.contrib import admin

from .models import Notice


@admin.register(Notice)
class NoticeAdmin(admin.ModelAdmin):
    list_display = ("reference", "organization", "recipient_email", "status", "outcome", "sent_at")
    list_filter = ("status", "outcome", "contact_source", "tlp")
    search_fields = ("reference", "recipient_email", "organization__name")
    # Transitions go through the workflow so the two-person rule and the audit log apply.
    readonly_fields = [field.name for field in Notice._meta.fields]

    def has_add_permission(self, request):
        return False
