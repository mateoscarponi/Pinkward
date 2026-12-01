from django import forms

from .lifecycle import MAX_ACCEPTANCE_DAYS, MIN_REASON
from .models import ResponseTargets


class FindingActionForm(forms.Form):
    action = forms.ChoiceField(choices=[("report_fixed", "Report as fixed"), ("reopen", "Reopen")])
    note = forms.CharField(
        required=False, max_length=2000, widget=forms.Textarea(attrs={"rows": 2})
    )


class AcceptanceRequestForm(forms.Form):
    reason = forms.CharField(
        min_length=MIN_REASON,
        max_length=2000,
        widget=forms.Textarea(attrs={"rows": 3}),
        help_text="Why the organization can live with this risk for now, and what limits it.",
    )
    expires_on = forms.DateField(
        label="Until",
        widget=forms.DateInput(attrs={"type": "date"}),
        help_text=f"The finding reopens the day after, with a retest. At most "
        f"{MAX_ACCEPTANCE_DAYS} days.",
    )


class AcceptanceDecisionForm(forms.Form):
    decision = forms.ChoiceField(choices=[("approve", "Approve"), ("reject", "Reject")])
    note = forms.CharField(required=False, max_length=2000)


class ResponseTargetsForm(forms.ModelForm):
    class Meta:
        model = ResponseTargets
        fields = ["immediate_days", "urgent_days", "planned_days", "monitor_days"]
        labels = {
            "immediate_days": "Immediate (days)",
            "urgent_days": "Urgent (days)",
            "planned_days": "Planned (days)",
            "monitor_days": "Monitor (days, empty for no deadline)",
        }

    def clean(self):
        cleaned = super().clean()
        order = [
            cleaned.get(name)
            for name in ("immediate_days", "urgent_days", "planned_days", "monitor_days")
        ]
        known = [days for days in order if days is not None]
        if known != sorted(known):
            raise forms.ValidationError(
                "A higher priority never gets more time: immediate ≤ urgent ≤ planned ≤ monitor."
            )
        return cleaned

    def days(self) -> dict[str, int | None]:
        data = self.cleaned_data
        return {
            "immediate": data["immediate_days"],
            "urgent": data["urgent_days"],
            "planned": data["planned_days"],
            "monitor": data["monitor_days"],
        }
