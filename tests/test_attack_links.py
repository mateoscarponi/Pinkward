"""Findings name ATT&CK without claiming the ICS matrix for every service, and link each ID."""

import pytest
from django.core.management import call_command
from django.urls import reverse

from knowledge.registry import get_knowledge_base
from orgs.models import Organization
from remediation.models import Finding


def test_links_follow_the_attack_url_scheme_for_both_matrices():
    kb = get_knowledge_base()
    vpn = dict(kb.get("ssl-vpn-gateway").technique_links)
    modbus = dict(kb.get("modbus-tcp").technique_links)
    assert vpn["T1133"] == "https://attack.mitre.org/techniques/T1133/"  # Enterprise
    assert modbus["T0883"] == "https://attack.mitre.org/techniques/T0883/"  # ICS
    assert modbus["T1692.001"] == "https://attack.mitre.org/techniques/T1692/001/"  # ICS v20
    assert dict(kb.get("modbus-tcp").mitigation_links)["M0930"].endswith("/mitigations/M0930/")


@pytest.mark.django_db
def test_an_it_service_is_not_labelled_as_industrial(client, make_user):
    user = make_user()
    call_command("load_training_data", username=user.username)
    org = Organization.objects.get(slug="saltmarsh-logistics-training")
    vpn = Finding.objects.get(organization=org, fingerprint_id="ssl-vpn-gateway")
    client.force_login(user)

    body = client.get(reverse("remediation:detail", args=[org.slug, vpn.pk])).content.decode()

    assert "MITRE ATT&amp;CK for ICS" not in body
    assert "What an attacker could do (MITRE ATT&amp;CK)" in body
    assert 'href="https://attack.mitre.org/techniques/T1133/" rel="noopener noreferrer"' in body
