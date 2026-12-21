from django import forms

from inventory.models import Asset

from .models import Tripwire
from .stix import TLP_MARKINGS
from .tripwires import homes


class DecoyLogForm(forms.Form):
    file = forms.FileField(
        label="Decoy log (JSON Lines)", help_text="Conpot JSON logs or the generic schema."
    )


class StixExportForm(forms.Form):
    tlp = forms.ChoiceField(
        choices=[(label, label) for label in TLP_MARKINGS], initial="TLP:GREEN", label="TLP"
    )
    days = forms.IntegerField(min_value=1, max_value=365, initial=30, label="Last N days")


class TripwireForm(forms.Form):
    kind = forms.ChoiceField(choices=Tripwire.Kind.choices, label="What it is")
    asset = forms.ModelChoiceField(
        Asset.objects.none(),
        label="The domain or site it belongs to",
        help_text="Only those you proved are yours.",
    )
    place = forms.CharField(
        max_length=200,
        label="Where it goes",
        help_text="For a fake page, its address after the domain, such as /old-admin/backup.zip. "
        "It must not exist. For a file or a key, say where you hide it, such as “Accounts folder, "
        "file old-keys.txt”. Never a real password.",
    )
    public = forms.BooleanField(
        required=False,
        label="Anybody on the internet can open that place",
        help_text="Then most touches are robots that try every site. We show them as background, "
        "not as a problem. A fake page is always public.",
    )

    def __init__(self, *args, organization, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["asset"].queryset = homes(organization)
        self.fields["asset"].label_from_instance = lambda asset: asset.identifier
