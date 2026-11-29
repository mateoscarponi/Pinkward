from django import forms

from .models import Level, TestingPolicy


class PolicyForm(forms.ModelForm):
    confirm = forms.BooleanField(
        label="I am authorized to have these systems tested and accept these rules of engagement.",
    )

    class Meta:
        model = TestingPolicy
        fields = [
            "level",
            "rules_of_engagement",
            "contact",
            "window_start",
            "window_end",
            "max_probes_per_minute",
            "protected_exception",
            "maintenance_start",
            "maintenance_end",
        ]
        widgets = {
            "window_start": forms.TimeInput(attrs={"type": "time"}),
            "window_end": forms.TimeInput(attrs={"type": "time"}),
            "maintenance_start": forms.DateTimeInput(attrs={"type": "datetime-local"}),
            "maintenance_end": forms.DateTimeInput(attrs={"type": "datetime-local"}),
        }

    def clean(self):
        data = super().clean()
        if data.get("level", 0) > Level.PASSIVE:
            if len((data.get("rules_of_engagement") or "").strip()) < 40:
                self.add_error(
                    "rules_of_engagement",
                    "Describe what may be tested, when and by whom (at least 40 characters).",
                )
            if not (data.get("contact") or "").strip():
                self.add_error("contact", "Give a contact who can stop the tests.")
        start, end = data.get("maintenance_start"), data.get("maintenance_end")
        if (start or end) and not (start and end and start < end):
            self.add_error(
                "maintenance_end", "The maintenance window needs a start before its end."
            )
        if (start or end) and len((data.get("protected_exception") or "").strip()) < 20:
            self.add_error("protected_exception", "Explain the exception (at least 20 characters).")
        return data


class SimulationForm(forms.Form):
    target = forms.CharField(max_length=253, help_text="An address or host name inside this scope.")
    port = forms.IntegerField(min_value=1, max_value=65535, initial=443)
    path = forms.CharField(max_length=200, initial="/")
    username = forms.CharField(max_length=120)
    password = forms.CharField(max_length=200, widget=forms.PasswordInput(render_value=False))

    def clean_path(self):
        path = self.cleaned_data["path"]
        if not path.startswith("/") or any(ch in path for ch in "\r\n "):
            raise forms.ValidationError("Give an absolute path without spaces.")
        return path
