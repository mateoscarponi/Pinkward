from __future__ import annotations

from datetime import timedelta

from django import forms
from django.utils import timezone

from .services import MAX_DAYS


class CodeForm(forms.Form):
    code = forms.CharField(
        label="Invitation code",
        max_length=40,
        help_text="The program gives it to you. You see everything before you decide.",
    )


class TermsForm(forms.Form):
    """What the organization decides, when it joins and at any later moment."""

    show_name = forms.TypedChoiceField(
        label="How the program sees you",
        choices=[
            ("no", "Only inside the totals, without your name"),
            ("yes", "With your name, and one line with your own counts"),
        ],
        coerce=lambda value: value == "yes",
        initial="no",
        widget=forms.RadioSelect,
    )
    ends_on = forms.DateField(
        label="Until",
        widget=forms.DateInput(attrs={"type": "date"}, format="%Y-%m-%d"),
        help_text="It ends by itself after this day. You can leave before, at any moment.",
    )

    def clean_ends_on(self):
        value, today = self.cleaned_data["ends_on"], timezone.localdate()
        if value < today:
            raise forms.ValidationError("Choose today or a later day.")
        limit = today + timedelta(days=MAX_DAYS)
        if value > limit:
            raise forms.ValidationError(
                f"At most {MAX_DAYS} days from today ({limit:%Y-%m-%d}). You can extend it later."
            )
        return value
