from django.contrib import admin

from .models import Membership, Organization


class MembershipInline(admin.TabularInline):
    model = Membership
    extra = 0
    autocomplete_fields = ("user",)


@admin.register(Organization)
class OrganizationAdmin(admin.ModelAdmin):
    list_display = ("name", "kind", "sector", "country", "created_at")
    list_filter = ("kind", "sector")
    search_fields = ("name", "slug")
    prepopulated_fields = {"slug": ("name",)}
    # Changed on the organization's own page, which asks for a confirmation and writes it down.
    readonly_fields = ("second_step_due",)
    inlines = [MembershipInline]


@admin.register(Membership)
class MembershipAdmin(admin.ModelAdmin):
    list_display = ("user", "organization", "role", "created_at")
    list_filter = ("role",)
    search_fields = ("user__username", "organization__name")
