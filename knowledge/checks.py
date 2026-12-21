from django.core import checks

from .changes import load_changes
from .chat_widgets import load as load_chat_widgets
from .combinations import load_rules
from .controls import load as load_controls
from .deadlines import load as load_deadlines
from .doors import load as load_doors
from .lookalikes import load as load_lookalikes
from .mail_senders import load as load_mail_senders
from .networks import load as load_networks
from .playbooks import load as load_playbooks
from .registry import load_directory
from .schema import SchemaError
from .support_dates import load as load_support_dates
from .vendor_access import load as load_vendor_access


@checks.register()
def knowledge_base_is_valid(app_configs=None, **kwargs):
    """Fail ``manage.py check`` (and CI) on an invalid fingerprint, change type, rule, the
    look-alike data, the network ownership data, the catalog of mail services, a compliance
    framework, the vendor access methods or the table of deadlines."""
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
    try:
        load_controls()
    except (SchemaError, OSError) as exc:
        errors.append(checks.Error(f"Invalid compliance frameworks: {exc}", id="knowledge.E007"))
    try:
        load_vendor_access()
    except (SchemaError, OSError) as exc:
        errors.append(checks.Error(f"Invalid vendor access methods: {exc}", id="knowledge.E008"))
    try:
        load_deadlines()
    except (SchemaError, OSError) as exc:
        errors.append(checks.Error(f"Invalid deadlines: {exc}", id="knowledge.E009"))
    try:
        load_support_dates()
    except (SchemaError, OSError) as exc:
        errors.append(checks.Error(f"Invalid support dates: {exc}", id="knowledge.E010"))
    try:
        load_doors()
    except (SchemaError, OSError) as exc:
        errors.append(checks.Error(f"Invalid ransomware doors: {exc}", id="knowledge.E011"))
    try:
        load_playbooks()
    except (SchemaError, OSError) as exc:
        errors.append(checks.Error(f"Invalid playbooks: {exc}", id="knowledge.E012"))
    try:
        load_chat_widgets()
    except (SchemaError, OSError) as exc:
        errors.append(checks.Error(f"Invalid chat widgets: {exc}", id="knowledge.E013"))
    return errors
