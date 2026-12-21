from __future__ import annotations

from django import forms

from .access import MAX_DAYS
from .models import ApiToken

CAN = ApiToken.Permission


class PassForm(forms.Form):
    name = forms.CharField(
        max_length=80,
        label="Which program, and on whose computer",
        help_text="So that you know which one to end later.",
    )
    permissions = forms.MultipleChoiceField(
        choices=CAN.choices,
        initial=[CAN.SUMMARY, CAN.FINDINGS],
        widget=forms.CheckboxSelectMultiple,
        label="What it may do",
        help_text="A program that touches systems gets a pass only to ask. Another one reads.",
    )
    days = forms.TypedChoiceField(
        choices=[(7, "7 days"), (30, "30 days"), (MAX_DAYS, f"{MAX_DAYS} days")],
        coerce=int,
        initial=30,
        label="It stops working after",
    )
    typed_text = forms.BooleanField(
        required=False,
        label="It may also read what your people wrote",
        help_text="Notes on problems, reasons for accepting a risk, and the like. Leave it off "
        "unless the program needs them.",
    )
    understood = forms.BooleanField(
        label="I understand who can end up with this data",
        help_text="The program reads the weak points of your organization. If it is an AI program, "
        "the company that makes it may receive them.",
    )

    def clean_permissions(self) -> list[str]:
        chosen = self.cleaned_data["permissions"]
        if CAN.GUARD in chosen and len(chosen) > 1:
            raise forms.ValidationError("A pass to ask before touching reads nothing: make two.")
        return chosen
