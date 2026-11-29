from django import forms

from remediation.models import Finding

from .models import Notice


class NoticeForm(forms.Form):
    findings = forms.ModelMultipleChoiceField(
        queryset=Finding.objects.none(), widget=forms.CheckboxSelectMultiple
    )
    recipient_email = forms.EmailField(label="Recipient")
    contact_source = forms.ChoiceField(
        choices=Notice.ContactSource.choices, label="Where the contact comes from"
    )
    contact_detail = forms.CharField(
        max_length=255,
        required=False,
        label="Source detail",
        help_text="For example the URL of the security.txt file.",
    )
    tlp = forms.ChoiceField(
        choices=Notice.Tlp.choices, initial=Notice.Tlp.AMBER_STRICT, label="Traffic Light Protocol"
    )
    note = forms.CharField(
        required=False,
        max_length=1000,
        widget=forms.Textarea(attrs={"rows": 3}),
        label="Short note (optional)",
        help_text="Plain text added to the fixed notice template.",
    )

    def __init__(self, *args, findings_queryset, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["findings"].queryset = findings_queryset


class NoticeActionForm(forms.Form):
    action = forms.ChoiceField(
        choices=[
            ("submit", "Submit for approval"),
            ("approve", "Approve"),
            ("reject", "Send back to draft"),
            ("send", "Send"),
            ("acknowledge", "Record acknowledgement"),
            ("cancel", "Cancel"),
        ]
    )
