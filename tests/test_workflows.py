"""Workflow and Compose files must parse the way GitHub and Docker parse them.

A YAML mistake in a workflow does not fail loudly: GitHub only shows a failed run with no jobs, so
every check silently stops running. These tests catch that before it is pushed.
"""

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
OTHER_YAML = [ROOT / ".github" / "dependabot.yml", ROOT / "docker-compose.yml"]
PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")


class StrictLoader(yaml.SafeLoader):
    """Rejects duplicate keys, which GitHub refuses and PyYAML silently overwrites."""


def _mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key {key!r}", key_node.start_mark
            )
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def load(path: Path):
    return yaml.load(path.read_text(encoding="utf-8"), Loader=StrictLoader)  # noqa: S506


def test_there_are_workflows():
    assert WORKFLOWS


@pytest.mark.parametrize("path", WORKFLOWS + OTHER_YAML, ids=lambda p: p.name)
def test_yaml_files_parse_strictly(path):
    assert isinstance(load(path), dict)


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_structure(path):
    workflow = load(path)
    # YAML 1.1 reads the bare key `on` as the boolean true.
    assert workflow.get("on", workflow.get(True)), "no trigger"
    assert "permissions" in workflow, "set least-privilege permissions at the top"
    assert workflow.get("jobs"), "no jobs"
    for name, job in workflow["jobs"].items():
        assert "runs-on" in job or "uses" in job, f"job {name} has no runner"


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_actions_are_pinned_to_a_commit(path):
    for job in load(path)["jobs"].values():
        for step in job.get("steps", []):
            uses = step.get("uses")
            if uses and not uses.startswith("./") and not uses.startswith("docker://"):
                assert PINNED.match(uses), f"{uses} is not pinned to a full commit SHA"
