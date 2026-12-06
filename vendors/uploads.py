"""Checks on a file someone uploads as evidence about a vendor (ADR 0018).

Only PDF, PNG and JPEG files, whose first bytes match their extension, up to a size limit and a
quota per organization. The platform keeps the bytes as they came, in the database, and never opens
them: no parsing, no preview, no thumbnail. The name is kept only to label the download, reduced to
a safe set of characters.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import PurePath

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db.models import Sum

TYPES = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
}
SIGNATURES = {
    "application/pdf": b"%PDF-",
    "image/png": b"\x89PNG\r\n\x1a\n",
    "image/jpeg": b"\xff\xd8\xff",
}
NAMES = {"application/pdf": "PDF", "image/png": "PNG image", "image/jpeg": "JPEG image"}
NAME_LENGTH = 100
_UNSAFE = re.compile(r"[^A-Za-z0-9 ._-]+")


@dataclass(frozen=True)
class Checked:
    content: bytes
    file_name: str
    content_type: str
    sha256: str

    @property
    def size(self) -> int:
        return len(self.content)


def safe_name(name: str, extension: str) -> str:
    """The upload's name reduced to letters, digits, spaces, dots, hyphens and underscores, with no
    folder, no leading dot or hyphen and no run of dots, and at most NAME_LENGTH characters."""
    base = PurePath(str(name).replace("\\", "/")).name
    stem = base[: -len(extension)] if base.lower().endswith(extension) else base
    stem = _UNSAFE.sub("_", stem)
    stem = re.sub(r"\.{2,}", ".", stem).strip(" ._-")
    stem = stem[: NAME_LENGTH - len(extension)].rstrip(" ._-")
    return (stem or "evidence") + extension


def megabytes(size: int) -> str:
    return f"{size / (1024 * 1024):.0f} MB" if size >= 1024 * 1024 else f"{size / 1024:.0f} KB"


def check(upload, organization) -> Checked:
    """Read and check ``upload``; raise ValidationError with a plain reason when it is refused."""
    if upload is None:
        raise ValidationError("Choose a file to upload.")
    extension = PurePath(str(upload.name or "")).suffix.lower()
    content_type = TYPES.get(extension)
    if content_type is None:
        raise ValidationError("Upload a PDF, PNG or JPEG file. Save other documents as PDF first.")
    limit = settings.VENDOR_EVIDENCE_MAX_BYTES
    if upload.size is not None and upload.size > limit:
        raise ValidationError(f"The file is larger than {megabytes(limit)}.")
    # Never more than one byte past the limit is read.
    content = upload.read(limit + 1)
    if len(content) > limit:
        raise ValidationError(f"The file is larger than {megabytes(limit)}.")
    if not content:
        raise ValidationError("The file is empty.")
    if not content.startswith(SIGNATURES[content_type]):
        raise ValidationError(
            f"The file does not look like a {NAMES[content_type]}: its first bytes do not match "
            "its name."
        )
    used = organization.vendor_evidence.aggregate(total=Sum("size"))["total"] or 0
    quota = settings.VENDOR_EVIDENCE_QUOTA_BYTES
    if used + len(content) > quota:
        raise ValidationError(
            f"{organization.name} already keeps {megabytes(used)} of vendor evidence, and the "
            f"limit is {megabytes(quota)}. Delete files you no longer need first."
        )
    return Checked(
        content=content,
        file_name=safe_name(upload.name or "", extension),
        content_type=content_type,
        sha256=hashlib.sha256(content).hexdigest(),
    )
