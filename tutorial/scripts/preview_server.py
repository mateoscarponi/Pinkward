"""Run a throwaway Breakwater on its own database, for recordings and walkthroughs.

Recording the tutorial's videos clicks real buttons: it accepts risks, retests findings and signs
rules of engagement. This script keeps that away from the database you use every day. It starts
``manage.py runlocal`` on a loopback port (8767 by default) with ``DATABASE_URL`` pointing at a
database of its own:

* by default a new, empty one, which ``runlocal`` fills with both training scenarios, exactly what
  a person sees the first time they run Breakwater;
* with ``--from-db``, a consistent copy of an existing database (SQLite's backup API, so a server
  that is running on the original does not matter). The original is only read.

Every start begins from a fresh copy, so each recording sees the same state. Training
organizations answer discovery, posture checks and search-engine lookups from recordings; the
recording scripts never use the actions that would contact a real domain.

Usage (from the repository root, with the project's virtual environment):

    python tutorial/scripts/preview_server.py
    python tutorial/scripts/preview_server.py --from-db db.sqlite3 --workdir /tmp/bw-preview
"""

from __future__ import annotations

import argparse
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote

REPOSITORY = Path(__file__).resolve().parents[2]


def fresh_database(workdir: Path, source: Path | None) -> Path:
    """Return the path of a new database in ``workdir``: empty, or a copy of ``source``."""
    workdir.mkdir(parents=True, exist_ok=True)
    target = workdir / "preview.sqlite3"
    for suffix in ("", "-wal", "-shm", "-journal"):
        Path(f"{target}{suffix}").unlink(missing_ok=True)
    if source is not None:
        if not source.is_file():
            raise SystemExit(f"No database at {source}.")
        with sqlite3.connect(source) as original, sqlite3.connect(target) as copy:
            original.backup(copy)
        original.close()
        copy.close()
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8767, help="loopback port (default 8767)")
    parser.add_argument("--from-db", type=Path, help="copy this database instead of a new one")
    parser.add_argument("--workdir", type=Path, help="folder for the copy (default: a new one)")
    args = parser.parse_args(argv)

    workdir = args.workdir or Path(tempfile.mkdtemp(prefix="breakwater-preview-"))
    database = fresh_database(workdir, args.from_db)
    env = dict(os.environ)
    env["DATABASE_URL"] = "sqlite:///" + quote(database.resolve().as_posix())
    env.setdefault("DJANGO_ENV", "development")
    env.setdefault("LOCAL_MODE", "true")
    print(f"Throwaway database: {database}", flush=True)
    command = [
        sys.executable,
        str(REPOSITORY / "manage.py"),
        "runlocal",
        f"127.0.0.1:{args.port}",
        "--noreload",
    ]
    try:
        return subprocess.call(command, cwd=REPOSITORY, env=env)  # noqa: S603 (fixed command)
    except KeyboardInterrupt:
        return 0
    finally:
        if args.workdir is None:
            shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
