from __future__ import annotations

from django import forms
from django.core.exceptions import ValidationError
from django.core.validators import URLValidator, validate_email

from inventory.models import Asset, visible
from remediation.models import Finding

from .models import ReportingPolicy, ResearchReport


class PolicyForm(forms.ModelForm):
    policy_url = forms.URLField(
        label="Address of your policy",
        required=False,
        assume_scheme="https",
        help_text="Where you published the policy text below.",
    )

    class Meta:
        model = ReportingPolicy
        fields = ["contact", "answer_days", "policy_url", "may_test"]
        labels = {
            "contact": "Where people write",
            "answer_days": "Days to answer",
            "may_test": "Promise not to sue people who act in good faith",
        }

    def clean_contact(self):
        value = self.cleaned_data["contact"].strip()
        if value.startswith("https://"):
            URLValidator(schemes=["https"])(value)
        else:
            validate_email(value)
        return value

    def clean_policy_url(self):
        value = self.cleaned_data["policy_url"]
        if value and not value.startswith("https://"):
            raise ValidationError("Use an https:// address.")
        return value


class ReportForm(forms.ModelForm):
    class Meta:
        model = ResearchReport
        fields = ["received_on", "summary", "details", "reporter", "asset", "finding", "state"]
        widgets = {
            "received_on": forms.DateInput(attrs={"type": "date"}, format="%Y-%m-%d"),
            "details": forms.Textarea(attrs={"rows": 4}),
        }
        labels = {
            "received_on": "Received on",
            "reporter": "Who reported it",
            "asset": "Which of your systems",
            "finding": "Problem to fix it belongs to",
            "state": "Where it stands",
        }

    def __init__(self, *args, organization, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["asset"].queryset = Asset.objects.filter(
            visible(), organization=organization, is_decoy=False
        ).order_by("identifier", "ip", "port")
        self.fields["asset"].empty_label = "Not sure, or none of them"
        self.fields["finding"].queryset = Finding.objects.filter(
            visible("asset__"), organization=organization
        ).select_related("asset")
        self.fields["finding"].empty_label = "None yet"
        self.fields["finding"].label_from_instance = lambda f: f"{f.title} ({f.asset.endpoint})"
