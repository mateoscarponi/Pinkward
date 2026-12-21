"""Record every video in course order, each one a separate browser session.

Start a throwaway Pinkward with a fresh database first (``../preview_server.py``). Videos that
change data come in the order of the course, so each one finds the state it expects. ``testing``,
``networks`` and ``proof`` need the training testing window: start that server with ``--any-hour``.
"""

import subprocess
import sys
from pathlib import Path

ORDER = [
    "welcome",
    "scopes",
    "networks",
    "surface",
    "changes",
    "lookalikes",
    "cloud",
    "vendors",
    "services",
    "posture",
    "mail",
    "testing",
    "drills",
    "problems",
    "priorities",
    "paths",
    "assistant",
    "notices",
    "alarms",
    "proof",
    "report",
    "compliance",
    "consultants",
    "portfolio",
    "tickets",
]

if __name__ == "__main__":
    here = Path(__file__).resolve().parent
    names = [a for a in sys.argv[1:] if not a.startswith("-")] or ORDER
    flags = [a for a in sys.argv[1:] if a.startswith("-")]
    failed = [n for n in names if subprocess.call([sys.executable, str(here / f"{n}.py"), *flags])]  # noqa: S603
    print("failed:", failed or "none")
    sys.exit(1 if failed else 0)
