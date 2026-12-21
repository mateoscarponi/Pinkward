"""Run a throwaway Pinkward on its own database, for recordings and walkthroughs.

Recording the tutorial's videos clicks real buttons: it accepts risks, retests findings and signs
rules of engagement. This script keeps that away from the database you use every day. It starts
``runlocal`` (through ``preview_app.py``) on a loopback port (8767 by default) with
``DATABASE_URL`` pointing at a database of its own:

* by default a new, empty one, which ``runlocal`` fills with both training scenarios, exactly what
  a person sees the first time they run Pinkward;
* with ``--from-db``, a consistent copy of an existing database (SQLite's backup API, so a server
  that is running on the original does not matter). The original is only read.

Every start begins from a fresh copy, so each recording sees the same state. Training
organizations answer discovery, posture checks, network checks and safe-test probes from
recordings or documentation addresses; the recording scripts never use the actions that would
contact a real domain, and the preview refuses any connection that would leave this computer.

Tests and retests need the training rules' window, 08:00 to 18:00 UTC. ``--any-hour`` signs those
rules again, only in the throwaway database, so that they allow tests at the current hour.

Usage (from the repository root, with the project's virtual environment):

    python tutorial/scripts/preview_server.py
    python tutorial/scripts/preview_server.py --any-hour
    python tutorial/scripts/preview_server.py --from-db db.sqlite3 --workdir /tmp/bw-preview
"""

from __future__ import annotations

import argparse
import os
import secrets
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
    parser.add_argument(
        "--any-hour",
        action="store_true",
        help="sign the training rules again so tests are allowed now, whatever the hour",
    )
    args = parser.parse_args(argv)

    workdir = args.workdir or Path(tempfile.mkdtemp(prefix="pinkward-preview-"))
    database = fresh_database(workdir, args.from_db)
    env = dict(os.environ)
    env["DATABASE_URL"] = "sqlite:///" + quote(database.resolve().as_posix())
    env.setdefault("DJANGO_ENV", "development")
    env.setdefault("LOCAL_MODE", "true")
    if args.from_db is None:  # a copy keeps the key of its .env: what it holds is sealed with it
        env.setdefault("DJANGO_SECRET_KEY", secrets.token_urlsafe(50))
    print(f"Throwaway database: {database}", flush=True)
    command = [
        sys.executable,
        str(Path(__file__).with_name("preview_app.py")),
        f"127.0.0.1:{args.port}",
        *(["--any-hour"] if args.any_hour else []),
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
