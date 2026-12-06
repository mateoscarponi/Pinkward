from __future__ import annotations

from datetime import timedelta

from django import forms

from orgs.models import Membership

from . import services
from .models import Grant, today

DATE = forms.DateInput(attrs={"type": "date"}, format="%Y-%m-%d")

LEVEL_HELP = {
    Grant.Level.VIEWER: "Sees every page of your organization and changes nothing.",
    Grant.Level.ANALYST: (
        "Can also work on it: update problems to fix, upload data, record reviews and run the "
        "safe tests your administrators allowed. Never an administrator."
    ),
}


def _check_end(value):
    if value < today():
        raise forms.ValidationError("Choose today or a later day.")
    limit = today() + timedelta(days=services.max_days())
    if value > limit:
        raise forms.ValidationError(
            f"At most {services.max_days()} days from today ({limit:%Y-%m-%d}). "
            "You can extend it later."
        )
    return value


class LevelField(forms.ChoiceField):
    def __init__(self, **kwargs):
        super().__init__(
            choices=Grant.Level.choices,
            widget=forms.RadioSelect,
            label="What they can do",
            **kwargs,
        )


class GrantForm(forms.Form):
    consultant = forms.CharField(
        label="The consultant's username or e-mail address",
        max_length=254,
        help_text="The one the operator of this platform gave them: ask the consultant.",
    )
    level = LevelField(initial=Grant.Level.VIEWER)
    purpose = forms.CharField(
        label="What they do for you",
        max_length=200,
        help_text="For the record. For example: monthly review of what is exposed.",
    )
    ends_on = forms.DateField(
        label="Until",
        widget=DATE,
        help_text="The access stops at the end of this day.",
    )

    def __init__(self, *args, organization, **kwargs):
        self.organization = organization
        super().__init__(*args, **kwargs)
        self.fields["ends_on"].initial = today() + timedelta(days=90)
        self.level_help = LEVEL_HELP

    def clean_consultant(self):
        consultant = services.find_consultant(self.cleaned_data["consultant"])
        if consultant is None:
            raise forms.ValidationError(
                "No consultant account matches. Check the spelling with the consultant: the "
                "operator of this platform must have opened their account as a consultant."
            )
        if Membership.objects.filter(user=consultant.user, organization=self.organization).exists():
            raise forms.ValidationError(
                "This person is already a member of your organization and needs no grant."
            )
        if (
            Grant.objects.active()
            .filter(organization=self.organization, consultant=consultant)
            .exists()
        ):
            raise forms.ValidationError(
                "This consultant already has access. Change or end it in the list below."
            )
        return consultant

    def clean_ends_on(self):
        return _check_end(self.cleaned_data["ends_on"])


class ChangeForm(forms.ModelForm):
    level = LevelField()

    class Meta:
        model = Grant
        fields = ["level", "purpose", "ends_on"]
        labels = {"purpose": "What they do for you", "ends_on": "Until"}
        help_texts = {"ends_on": "The access stops at the end of this day."}
        widgets = {"ends_on": DATE}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.level_help = LEVEL_HELP

    def clean_ends_on(self):
        return _check_end(self.cleaned_data["ends_on"])


class EndForm(forms.Form):
    note = forms.CharField(
        label="Why it ends",
        max_length=300,
        required=False,
        help_text="For example: the engagement finished.",
    )
