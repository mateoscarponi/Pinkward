from django import forms

from .stix import TLP_MARKINGS


class DecoyLogForm(forms.Form):
    file = forms.FileField(
        label="Decoy log (JSON Lines)", help_text="Conpot JSON logs or the generic schema."
    )


class StixExportForm(forms.Form):
    tlp = forms.ChoiceField(
        choices=[(label, label) for label in TLP_MARKINGS], initial="TLP:GREEN", label="TLP"
    )
    days = forms.IntegerField(min_value=1, max_value=365, initial=30, label="Last N days")
