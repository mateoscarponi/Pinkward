"""Recorded answers of model providers, for the evals in the test suite (ADR 0013).

Everything here is synthetic: no model was asked, and every value is a documentation one. The
answers are about the test suite's Redis finding (sources S1 to S7) and follow the shapes of a
Messages-style API (``hosted/``) and of Ollama's chat and model list (``local/``). ``good`` passes
every check; each other hosted answer breaks one: an invented command or setting, an item without
a source, an unknown source, an invented weakness or link, or a plan without the primary fix.
"""

import json
from pathlib import Path

FOLDER = Path(__file__).resolve().parent


def load(name: str) -> bytes:
    """The raw recorded body, as the transport would return it (``hosted/good``)."""
    return (FOLDER / f"{name}.json").read_bytes()


def answer(name: str) -> dict:
    return json.loads(load(name))
