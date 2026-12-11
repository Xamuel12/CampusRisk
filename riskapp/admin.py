from django.contrib import admin

from .models import Asset, Profile, RiskAuditEvent, RiskParameter, RiskScenario, SecurityControl, SimulationResult

admin.site.register(Asset)
admin.site.register(RiskScenario)
admin.site.register(SecurityControl)
admin.site.register(RiskParameter)
admin.site.register(SimulationResult)


@admin.register(Profile)
class ProfileAdmin(admin.ModelAdmin):
    list_display = ("user", "role", "department")
    list_filter = ("role", "department")
    search_fields = ("user__username", "user__email")


@admin.register(RiskAuditEvent)
class RiskAuditEventAdmin(admin.ModelAdmin):
    list_display = ("action", "owner", "assessment", "created_at")
    list_filter = ("action", "created_at")
    search_fields = ("details", "owner__username")
    readonly_fields = ("owner", "assessment", "action", "details", "created_at")
