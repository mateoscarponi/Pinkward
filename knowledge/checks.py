from django.core import checks

from .changes import load_changes
from .combinations import load_rules
from .lookalikes import load as load_lookalikes
from .mail_senders import load as load_mail_senders
from .networks import load as load_networks
from .registry import load_directory
from .schema import SchemaError


@checks.register()
def knowledge_base_is_valid(app_configs=None, **kwargs):
    """Fail ``manage.py check`` (and CI) on an invalid fingerprint, change type, rule, the
    look-alike data, the network ownership data or the catalog of mail services."""
    errors = []
    try:
        load_directory()
    except (SchemaError, OSError) as exc:
        errors.append(checks.Error(f"Invalid knowledge base: {exc}", id="knowledge.E001"))
    try:
        load_changes()
    except (SchemaError, OSError) as exc:
        errors.append(checks.Error(f"Invalid surface-change types: {exc}", id="knowledge.E002"))
    try:
        load_rules()
    except (SchemaError, OSError) as exc:
        errors.append(checks.Error(f"Invalid combination rules: {exc}", id="knowledge.E003"))
    try:
        load_lookalikes()
    except (SchemaError, OSError) as exc:
        errors.append(checks.Error(f"Invalid look-alike data: {exc}", id="knowledge.E004"))
    try:
        load_networks()
    except (SchemaError, OSError) as exc:
        errors.append(checks.Error(f"Invalid network data: {exc}", id="knowledge.E005"))
    try:
        load_mail_senders()
    except (SchemaError, OSError) as exc:
        errors.append(checks.Error(f"Invalid mail services: {exc}", id="knowledge.E006"))
    return errors
