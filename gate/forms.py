from __future__ import annotations

import ipaddress

from django import forms

from scopes.validators import normalize_domain

from .services import MAX_FILE_DAYS

MAX_ENTRIES = 200


class NeverForm(forms.Form):
    entries = forms.CharField(
        required=False,
        max_length=20_000,
        widget=forms.Textarea(attrs={"rows": 5, "spellcheck": "false"}),
        label="Never touch these",
        help_text="One address, network or name on each line. A name covers everything under it. "
        "If you write a name, write its address too.",
    )

    def clean_entries(self) -> list[str]:
        found = []
        for line in filter(None, map(str.strip, self.cleaned_data["entries"].splitlines())):
            try:
                network = ipaddress.ip_network(line, strict=False)
            except ValueError:
                try:
                    found.append(normalize_domain(line))
                except forms.ValidationError:
                    raise forms.ValidationError(
                        f"“{line[:80]}” is not an address, a network or a name."
                    ) from None
            else:
                found.append(str(network))
        if len(found) > MAX_ENTRIES:
            raise forms.ValidationError(f"Write at most {MAX_ENTRIES} lines.")
        return sorted(set(found))


class FileForm(forms.Form):
    days = forms.TypedChoiceField(
        choices=[(1, "1 day"), (3, "3 days"), (7, "7 days"), (MAX_FILE_DAYS, "14 days")],
        coerce=int,
        label="It stops being good after",
        help_text="Choose the shortest that works. You cannot take the file back.",
    )
