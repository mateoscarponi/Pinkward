from django import forms

from .models import Asset, ImportBatch

UPLOADED = (
    ImportBatch.Source.SHADOWSERVER,
    ImportBatch.Source.INVENTORY,
    ImportBatch.Source.NMAP,
    ImportBatch.Source.NUCLEI,
    ImportBatch.Source.PROWLER,
    ImportBatch.Source.SCUBAGEAR,
    ImportBatch.Source.SCUBAGOGGLES,
)


class ImportForm(forms.Form):
    source = forms.ChoiceField(
        choices=[(source.value, source.label) for source in UPLOADED],
        label="Data source",
    )
    file = forms.FileField(
        label="The file", help_text="Up to 10 MB. What is not proven to be yours is discarded."
    )
    complete_snapshot = forms.BooleanField(
        required=False,
        label="This file is a complete snapshot",
        help_text="Tick if the file lists every exposed service the source saw in your scopes. "
        "Services missing from it are then marked as resolved. For nuclei, tick it if you ran all "
        "its checks on everything of yours: what it no longer lists is closed.",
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
