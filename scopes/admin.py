from django.contrib import admin

from .models import OwnershipProof, Scope


class OwnershipProofInline(admin.TabularInline):
    model = OwnershipProof
    extra = 0
    fields = ("method", "status", "valid_until", "attested_by", "last_error")
    readonly_fields = fields
    can_delete = False


@admin.register(Scope)
class ScopeAdmin(admin.ModelAdmin):
    list_display = ("value", "kind", "organization", "verified_until")
    list_filter = ("kind",)
    search_fields = ("value", "organization__name")
    readonly_fields = ("verified_until", "created_by", "created_at")
    inlines = [OwnershipProofInline]


@admin.register(OwnershipProof)
class OwnershipProofAdmin(admin.ModelAdmin):
    list_display = ("scope", "method", "status", "valid_until", "attempts")
    list_filter = ("method", "status")
    search_fields = ("scope__value",)
    # Proof state changes go through the application so they are validated and audited.
    readonly_fields = [field.name for field in OwnershipProof._meta.fields]

    def has_add_permission(self, request):
        return False
