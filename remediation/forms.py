from django import forms


class FindingActionForm(forms.Form):
    action = forms.ChoiceField(
        choices=[
            ("report_fixed", "Report as fixed"),
            ("accept_risk", "Accept the risk"),
            ("reopen", "Reopen"),
        ]
    )
    note = forms.CharField(
        required=False, max_length=2000, widget=forms.Textarea(attrs={"rows": 2})
    )
