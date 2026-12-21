from django import forms

from .models import Asset, ImportBatch


class ImportForm(forms.Form):
    source = forms.ChoiceField(
        choices=[
            (ImportBatch.Source.SHADOWSERVER, ImportBatch.Source.SHADOWSERVER.label),
            (ImportBatch.Source.INVENTORY, ImportBatch.Source.INVENTORY.label),
        ],
        label="Data source",
    )
    file = forms.FileField(
        label="CSV file", help_text="Up to 10 MB. Rows outside verified scopes are discarded."
    )
    complete_snapshot = forms.BooleanField(
        required=False,
        label="This file is a complete snapshot",
        help_text="Tick if the file lists every exposed service the source saw in your scopes. "
        "Services missing from it are then marked as resolved.",
    )


class AssetContextForm(forms.ModelForm):
    class Meta:
        model = Asset
        fields = [
            "vendor",
            "product",
            "version",
            "support_ends",
            "criticality",
            "exposure_control",
            "is_decoy",
        ]
        labels = {
            "vendor": "Maker",
            "product": "Product",
            "version": "Version",
            "support_ends": "Support ends on (optional)",
            "criticality": "Criticality",
            "exposure_control": "Compensating control (optional)",
            "is_decoy": "This is a decoy (honeypot) I operate",
        }
        help_texts = {
            "version": "As the device shows it, for example 7.4.8.",
            "support_ends": "If your maker or your contract gives you another date than ours.",
        }
        widgets = {
            "exposure_control": forms.Textarea(attrs={"rows": 2}),
            "support_ends": forms.DateInput(attrs={"type": "date"}, format="%Y-%m-%d"),
        }
