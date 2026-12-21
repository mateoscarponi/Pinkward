from __future__ import annotations

from datetime import timedelta

from django import forms
from django.core.exceptions import ValidationError
from django.utils import timezone

from .models import Declaration

LONGEST = timedelta(days=365)


class DeclarationForm(forms.ModelForm):
    stand_behind = forms.BooleanField(
        label="I can speak for the organization, and this is true as far as I know",
        help_text="Your name and today's date go next to the answer. You stand behind it.",
    )

    class Meta:
        model = Declaration
        fields = ["answer", "note", "look_again_on"]
        labels = {"answer": "Your answer", "note": "Short note", "look_again_on": "Ask again on"}
        help_texts = {
            "note": "Which product, which part is missing, since when. Never a password.",
            "look_again_on": "Within a year. After that day the answer no longer counts.",
        }
        widgets = {
            "look_again_on": forms.DateInput(attrs={"type": "date"}, format="%Y-%m-%d"),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # An answer is given again from today, never stretched from the old date.
        self.initial["look_again_on"] = timezone.localdate() + LONGEST

    def clean_look_again_on(self):
        day = self.cleaned_data["look_again_on"]
        today = timezone.localdate()
        if not today < day <= today + LONGEST:
            raise ValidationError("Choose a day after today and within a year.")
        return day

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("answer") == Declaration.Answer.PARTLY and not cleaned.get("note"):
            self.add_error("note", "Say which part is missing.")
        return cleaned
