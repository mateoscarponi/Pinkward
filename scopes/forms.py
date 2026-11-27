from django import forms
from django.core.exceptions import ValidationError

from .models import OwnershipProof, Scope
from .validators import normalize_domain, normalize_network


class ScopeForm(forms.Form):
    kind = forms.ChoiceField(choices=Scope.Kind.choices, label="Type")
    value = forms.CharField(
        max_length=255,
        label="Network or domain",
        help_text="For example 203.0.113.0/24 or plant.example.org.",
    )
    label = forms.CharField(max_length=120, required=False, label="Description (optional)")

    def __init__(self, *args, organization, **kwargs):
        super().__init__(*args, **kwargs)
        self.organization = organization

    def clean(self):
        data = super().clean()
        kind, value = data.get("kind"), data.get("value")
        if kind and value:
            try:
                normalised = (
                    normalize_network(value) if kind == Scope.Kind.CIDR else normalize_domain(value)
                )
            except ValidationError as exc:
                self.add_error("value", exc)
                return data
            if Scope.objects.filter(
                organization=self.organization, kind=kind, value=normalised
            ).exists():
                self.add_error("value", "This scope already exists.")
            data["value"] = normalised
        return data


class ProofStartForm(forms.Form):
    method = forms.ChoiceField(choices=OwnershipProof.Method.choices)
    note = forms.CharField(
        required=False,
        max_length=2000,
        widget=forms.Textarea(attrs={"rows": 3}),
        label="Note for the reviewer (attestations only)",
        help_text="For example: the ISP ticket that confirms the allocation.",
    )


class AttestationDecisionForm(forms.Form):
    decision = forms.ChoiceField(choices=[("approve", "Approve"), ("reject", "Reject")])
    justification = forms.CharField(
        max_length=2000,
        widget=forms.Textarea(attrs={"rows": 3}),
        help_text="How ownership was confirmed, or why it was rejected.",
    )
