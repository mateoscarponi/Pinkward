"""``{% script "js/file.js" %}``: one of the platform's own scripts, pinned by its hash.

The content security policy allows only scripts served by the platform itself (``script-src
'self'``, no inline code). The tag adds the file's SHA-384 as Subresource Integrity (R16.1), so a
browser refuses a script whose bytes differ from the ones the page was rendered with, and defers it
until the page is parsed. There is no third-party code: every script is the platform's own.
"""

from __future__ import annotations

import base64
import hashlib
import os
from functools import lru_cache

from django import template
from django.contrib.staticfiles import finders
from django.contrib.staticfiles.storage import staticfiles_storage
from django.templatetags.static import static
from django.utils.html import format_html

register = template.Library()


@lru_cache(maxsize=64)
def _digest(path: str, source: str, changed: int) -> str:
    if source:
        with open(source, "rb") as handle:
            data = handle.read()
    else:
        with staticfiles_storage.open(path) as handle:
            data = handle.read()
    return "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode("ascii")


def integrity(path: str) -> str:
    """The Subresource Integrity value of a static file, recomputed when the file changes."""
    source = finders.find(path) or ""
    changed = os.stat(source).st_mtime_ns if source else 0
    return _digest(path, source, changed)


@register.simple_tag
def script(path: str) -> str:
    return format_html(
        '<script src="{}" integrity="{}" defer></script>', static(path), integrity(path)
    )
