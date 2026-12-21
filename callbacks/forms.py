import re

from django import forms
from django.core.exceptions import ValidationError

from assistant.redaction import EMAIL
from vendors.forms import looks_secret

from .models import CallbackDrill, Procedure

NUMBER = re.compile(r"\d(?:[\s().-]*\d){6,}")  # a phone or an account


class ProcedureForm(forms.ModelForm):
    class Meta:
        model = Procedure
        fields = ["known_numbers", "second_person", "amount", "waiting_hours", "helpers", "tell"]
        labels = {
            "known_numbers": "Where you keep the numbers that you trust",
            "second_person": "Who gives the second yes",
            "amount": "From what amount a payment needs the second yes",
            "waiting_hours": "Hours to wait before paying to a new account",
            "helpers": "Who may reset a sign-in or ask to see a screen",
            "tell": "Whom to tell when something looks wrong",
        }
        help_texts = {
            "known_numbers": "Such as “the supplier list in the accounts program” or “the signed "
            "contracts”. Never the numbers themselves.",
            "second_person": "A role, such as “the office manager”. No names.",
            "amount": "Such as “$1,000”. Empty means every payment to a new account.",
            "waiting_hours": "Time for the real supplier to notice. Up to 240.",
            "helpers": "Such as “only our IT company, and only after we call them”.",
            "tell": "A role, such as “the person who runs IT”.",
        }
        widgets = {"waiting_hours": forms.NumberInput(attrs={"min": 0, "max": 240})}

    def clean_waiting_hours(self):
        hours = self.cleaned_data["waiting_hours"]
        if hours > 240:
            raise ValidationError("Choose 240 hours or less.")
        return hours

    def clean(self):
        cleaned = super().clean()
        for name in ("known_numbers", "second_person", "helpers", "tell"):
            text = cleaned.get(name) or ""
            if EMAIL.search(text) or NUMBER.search(text) or looks_secret(text):
                self.add_error(name, "Write a role or a place, not an address, a number or a key.")
        return cleaned


class ResultForm(forms.Form):
    result = forms.ChoiceField(choices=CallbackDrill.Result.choices)
    minutes = forms.IntegerField(min_value=0, max_value=600, required=False)
