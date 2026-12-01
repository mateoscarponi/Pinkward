from django.core import checks

from .changes import load_changes
from .combinations import load_rules
from .registry import load_directory
from .schema import SchemaError


@checks.register()
def knowledge_base_is_valid(app_configs=None, **kwargs):
    """Fail ``manage.py check`` (and CI) on an invalid fingerprint, change type or rule."""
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
    return errors
