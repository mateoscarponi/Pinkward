from django.core import checks

from .registry import load_directory
from .schema import SchemaError


@checks.register()
def knowledge_base_is_valid(app_configs=None, **kwargs):
    """Fail ``manage.py check`` (and CI) if any fingerprint is invalid."""
    try:
        load_directory()
    except (SchemaError, OSError) as exc:
        return [checks.Error(f"Invalid knowledge base: {exc}", id="knowledge.E001")]
    return []
