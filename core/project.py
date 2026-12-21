"""Where the project lives: its site and its repository, linked from every page of the application.

Neither address is written in the code. Both come from the settings; in local mode, the repository
is the one this copy was cloned from, and the site is the copy built on this computer.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from django.conf import settings

LOCAL_HOSTS = {"localhost", "127.0.0.1"}
GITHUB = re.compile(r"github\.com[:/]([\w.-]+/[\w.-]+?)(?:\.git)?/?$")


@lru_cache(maxsize=1)
def _cloned_from(root: Path) -> str:
    """The GitHub address of this copy's ``origin``, read from its git folder. No program runs."""
    try:
        git = root / ".git"
        if git.is_file():  # a worktree: the file points to its folder, and that to the shared one
            git = (root / git.read_text(encoding="utf-8").removeprefix("gitdir:").strip()).resolve()
            git = (git / (git / "commondir").read_text(encoding="utf-8").strip()).resolve()
        config = (git / "config").read_text(encoding="utf-8")
    except OSError:
        return ""
    origin = re.search(r'\[remote "origin"\][^\[]*?\burl\s*=\s*(\S+)', config)
    found = GITHUB.search(origin.group(1)) if origin else None
    return f"https://github.com/{found.group(1)}" if found else ""


def repository_url() -> str:
    given = settings.REPOSITORY_URL.rstrip("/")
    if given or not settings.LOCAL_MODE:
        return given
    return _cloned_from(settings.BASE_DIR)


def built_site() -> Path | None:
    """The site's folder, if it was built on this computer (``cd site && npm run build``)."""
    dist = settings.BASE_DIR / "site" / "dist"
    return dist if (dist / "index.html").is_file() else None


def project_url() -> str:
    """The project's site or, where there is none to show, its repository."""
    site = settings.SITE_URL
    if site and urlsplit(site).hostname in LOCAL_HOSTS and built_site() is None:
        site = ""
    return site or repository_url()
