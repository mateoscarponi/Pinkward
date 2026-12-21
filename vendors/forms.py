"""The forms of the vendor access register (ADR 0018)."""

from __future__ import annotations

import re

from django import forms
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError

from inventory.models import Asset, visible
from knowledge import vendor_access
from orgs.models import Membership

from . import uploads
from .models import AccessReview, Vendor, VendorAccess, VendorEvidence, today

DATE = forms.DateInput(attrs={"type": "date"}, format="%Y-%m-%d")
# What a vendor can reach: systems and names, never a certificate or a mail domain.
REACHABLE = (
    Asset.Kind.SERVICE,
    Asset.Kind.HOSTNAME,
    Asset.Kind.IP,
    Asset.Kind.DOMAIN,
    Asset.Kind.CLOUD_STORAGE,
    Asset.Kind.CODE_REPOSITORY,
)
# A password or a key pasted where its name belongs: a private key, a well-known key prefix, or a
# long run of letters mixed with digits, as random keys are.
_PREFIXES = re.compile(
    r"-----BEGIN|\bAKIA[0-9A-Z]{12,}|\bgh[pousr]_[A-Za-z0-9]{20,}|\bxox[abprs]-"
    r"|\bsk-[A-Za-z0-9_-]{16,}|\b[rsp]k_(live|test)_|password\s*[=:]",
    re.IGNORECASE,
)
_RUN = re.compile(r"[A-Za-z0-9+/=]{32,}")


def looks_secret(value: str) -> bool:
    text = value or ""
    if _PREFIXES.search(text):
        return True
    return any(re.search(r"\d", run) and re.search(r"[A-Za-z]", run) for run in _RUN.findall(text))


def reachable_assets(organization):
    """The systems of ``organization`` a vendor access can point at: verified, not a trap."""
    return (
        Asset.objects.filter(organization=organization, kind__in=REACHABLE, is_decoy=False)
        .filter(visible())
        .order_by("kind", "ip", "port", "identifier")
    )


def owners(organization):
    """The members who can answer for an access: they must be able to review it."""
    members = Membership.objects.filter(
        organization=organization,
        role__in=[Membership.Role.ANALYST, Membership.Role.ADMIN],
        user__is_active=True,
    ).values_list("user_id", flat=True)
    return get_user_model().objects.filter(pk__in=list(members)).order_by("username")


class OwnerField(forms.ModelChoiceField):
    def label_from_instance(self, user):
        full = user.get_full_name()
        return f"{full} ({user.username})" if full else user.username


class VendorForm(forms.ModelForm):
    class Meta:
        model = Vendor
        fields = ["name", "service", "contact", "notes"]
        labels = {
            "name": "Vendor name",
            "service": "What they do for you",
            "contact": "Security contact",
            "notes": "Notes",
        }
        widgets = {"notes": forms.Textarea(attrs={"rows": 3})}

    def __init__(self, *args, organization, **kwargs):
        super().__init__(*args, **kwargs)
        self.organization = organization
        self.fields["notes"].help_text = "Never a password or a key."

    def clean_name(self):
        name = " ".join(self.cleaned_data["name"].split())
        taken = Vendor.objects.filter(organization=self.organization, name__iexact=name)
        if self.instance.pk:
            taken = taken.exclude(pk=self.instance.pk)
        if taken.exists():
            raise ValidationError("A vendor with this name is already in the register.")
        return name

    def clean_notes(self):
        notes = self.cleaned_data["notes"]
        if looks_secret(notes):
            raise ValidationError(
                "This looks like a password or a key. Keep secrets in a password manager."
            )
        return notes


class AccessForm(forms.ModelForm):
    owner = OwnerField(
        queryset=get_user_model().objects.none(),
        required=False,
        label="Who answers for it",
        empty_label="Nobody yet",
        help_text="The person in your organization who reviews it and gets the reminders. "
        "Without one, the reminders go to the administrators.",
    )
    assets = forms.ModelMultipleChoiceField(
        queryset=Asset.objects.none(),
        widget=forms.CheckboxSelectMultiple,
        label="What it reaches",
        required=False,
    )
    can = forms.MultipleChoiceField(
        choices=VendorAccess.Can.choices,
        widget=forms.CheckboxSelectMultiple,
        required=False,
        label="What it can do",
    )

    class Meta:
        model = VendorAccess
        fields = [
            "vendor",
            "method",
            "purpose",
            "account",
            "assets",
            "other_systems",
            "can",
            "acts_alone",
            "owner",
            "starts_on",
            "ends_on",
            "review_every",
            "last_reviewed_on",
        ]
        labels = {
            "vendor": "Vendor",
            "method": "How they get in",
            "purpose": "What for",
            "account": "Which account, tool or key",
            "other_systems": "Other systems",
            "acts_alone": "It acts alone",
            "starts_on": "Since",
            "ends_on": "Until",
            "review_every": "Review it",
            "last_reviewed_on": "Last reviewed on",
        }
        help_texts = {
            "ends_on": "The day the access must be turned off. Pick the end of the work or the "
            "contract; you can move it at a review.",
            "last_reviewed_on": "The last time someone checked that it is still needed and still "
            "limited. For a new access, today.",
        }
        widgets = {"starts_on": DATE, "ends_on": DATE, "last_reviewed_on": DATE}

    def __init__(self, *args, organization, **kwargs):
        super().__init__(*args, **kwargs)
        self.organization = organization
        self.fields["vendor"].queryset = Vendor.objects.filter(organization=organization)
        self.fields["vendor"].empty_label = "Choose the vendor"
        self.fields["owner"].queryset = owners(organization)
        self.fields["assets"].queryset = reachable_assets(organization)
        if self.instance.pk:
            # An access stays with its vendor; a new vendor gets a new access.
            self.fields["vendor"].disabled = True
        else:
            self.fields["last_reviewed_on"].initial = today()
            self.fields["starts_on"].initial = today()

    def clean_account(self):
        account = self.cleaned_data["account"]
        if looks_secret(account):
            raise ValidationError(
                "This looks like a password or a key. Write only its name, so people can find it."
            )
        return account

    def clean_other_systems(self):
        names = self.cleaned_data["other_systems"]
        if looks_secret(names):
            raise ValidationError("This looks like a password or a key. Write only the names.")
        return names

    def clean_last_reviewed_on(self):
        reviewed = self.cleaned_data["last_reviewed_on"]
        if reviewed and reviewed > today():
            raise ValidationError("A review cannot be in the future.")
        return reviewed

    def clean(self):
        cleaned = super().clean()
        starts, ends = cleaned.get("starts_on"), cleaned.get("ends_on")
        if starts and ends and ends < starts:
            self.add_error("ends_on", "The access cannot end before it starts.")
        if not cleaned.get("assets") and not cleaned.get("other_systems"):
            self.add_error("assets", "Choose at least one system it reaches, or name it below.")
        return cleaned


class ReviewForm(forms.Form):
    decision = forms.ChoiceField(
        choices=AccessReview.Decision.choices,
        widget=forms.RadioSelect,
        label="Is it still needed?",
    )
    confirmed = forms.MultipleChoiceField(
        required=False, widget=forms.CheckboxSelectMultiple, label="What you checked"
    )
    ends_on = forms.DateField(
        required=False,
        widget=DATE,
        label="New end date",
        help_text="When it is kept, leave it empty to keep the current one.",
    )
    note = forms.CharField(
        required=False,
        max_length=2000,
        widget=forms.Textarea(attrs={"rows": 3}),
        label="Note",
        help_text="What you found or changed. Never a password or a key.",
    )

    def __init__(self, *args, access: VendorAccess, **kwargs):
        super().__init__(*args, **kwargs)
        self.access = access
        method = vendor_access.method(access.method)
        self.items = method.review if method else ()
        self.fields["confirmed"].choices = [(item.id, item.text) for item in self.items]

    def clean_note(self):
        note = self.cleaned_data["note"]
        if looks_secret(note):
            raise ValidationError(
                "This looks like a password or a key. Keep secrets in a password manager."
            )
        return note

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("decision") != AccessReview.Decision.KEEP:
            return cleaned
        ends_on = cleaned.get("ends_on")
        on = today()
        if ends_on is not None and ends_on < on:
            self.add_error("ends_on", "The new end date cannot be in the past.")
        elif ends_on is not None and ends_on < self.access.starts_on:
            self.add_error("ends_on", "The access cannot end before it starts.")
        elif ends_on is None and self.access.ends_on < on:
            self.add_error(
                "ends_on",
                "Its end date has passed: give a new one to keep it, or choose to end it.",
            )
        return cleaned


class EndForm(forms.Form):
    note = forms.CharField(
        required=False,
        max_length=300,
        label="Why it ends",
        help_text="For example: the contract ended, or the account was turned off.",
    )


class EvidenceForm(forms.Form):
    kind = forms.ChoiceField(choices=VendorEvidence.Kind.choices, label="What it is")
    title = forms.CharField(
        max_length=200,
        label="Title",
        help_text="For example: SOC 2 Type II report, January to December.",
    )
    covers_until = forms.DateField(
        required=False,
        widget=DATE,
        label="Covers until",
        help_text="The end of the period the report covers, or the day the certificate expires. "
        "Without it, the file counts as current for a year after you upload it.",
    )
    file = forms.FileField(label="File", help_text="A PDF, PNG or JPEG file.")

    def __init__(self, *args, organization, **kwargs):
        super().__init__(*args, **kwargs)
        self.organization = organization
        self.checked: uploads.Checked | None = None
        self.fields["file"].help_text = (
            f"A PDF, PNG or JPEG file, up to "
            f"{uploads.megabytes(settings.VENDOR_EVIDENCE_MAX_BYTES)}."
        )

    def clean_file(self):
        self.checked = uploads.check(self.cleaned_data.get("file"), self.organization)
        return self.cleaned_data.get("file")
