from django.core import checks

from .changes import load_changes
from .registry import load_directory
from .schema import SchemaError


@checks.register()
def knowledge_base_is_valid(app_configs=None, **kwargs):
    """Fail ``manage.py check`` (and CI) if any fingerprint or surface-change type is invalid."""
    errors = []
    try:
        load_directory()
    except (SchemaError, OSError) as exc:
        errors.append(checks.Error(f"Invalid knowledge base: {exc}", id="knowledge.E001"))
    try:
        load_changes()
    except (SchemaError, OSError) as exc:
        errors.append(checks.Error(f"Invalid surface-change types: {exc}", id="knowledge.E002"))
    return errors
