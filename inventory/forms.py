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
        fields = ["criticality", "exposure_control", "is_decoy"]
        labels = {
            "criticality": "Criticality",
            "exposure_control": "Compensating control (optional)",
            "is_decoy": "This is a decoy (honeypot) I operate",
        }
        widgets = {"exposure_control": forms.Textarea(attrs={"rows": 2})}
