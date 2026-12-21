"""What each result means and how to fix it, in plain words."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Verdict:
    key: str
    title: str
    badge: str
    label: str
    why: str
    steps: tuple[str, ...]


_LOCK = (
    "Keep a lock file with hashes in the project: package-lock.json with npm ci, uv.lock, "
    "poetry.lock, or requirements.txt with pip install --require-hashes. A package that changed "
    "is then refused."
)
_ONE_INDEX = (
    "Python: tie each private package to your own index. In uv, mark the index explicit = true "
    "and name it in tool.uv.sources; in Poetry, use priority = explicit and source. With pip, use "
    "one index only (--index-url): your own, set up so that it never looks outside for your "
    "private names."
)
_SCOPE = (
    "JavaScript: give private packages a scope, as in @your-company/name, that belongs to your "
    "organization on npm, and send that scope to your registry with a line in .npmrc: "
    "@your-company:registry=https://your-registry."
)
_RIGHT_ONE = "If it is the right one, say so here and it leaves this list."

# The ones to look at, worst first.
RISKY = (
    Verdict(
        "mixed",
        "Private names that a stranger could take over",
        "fail",
        "Fix first",
        "The public list does not have these names, and the project looks for packages in the "
        "public index and in another one at the same time. If someone publishes the same name in "
        "public, your computers may install theirs instead of yours.",
        (_ONE_INDEX, _LOCK, "Upload the file again to see the result."),
    ),
    Verdict(
        "missing",
        "Names that do not exist in public",
        "fail",
        "Check now",
        "The public list does not have these names. Either the name is made up, which AI "
        "assistants sometimes do, or it is a private package of yours. In both cases someone else "
        "may be able to publish it, and your next install would run their code.",
        (
            "Ask whoever wrote the line where the name came from. If nobody knows, remove it and "
            "find the package on the web site of the project that makes it.",
            "If it is private, tie it to your own index or scope as explained below.",
            _ONE_INDEX,
            _SCOPE,
            _LOCK,
            "Upload the file again to see the result.",
        ),
    ),
    Verdict(
        "unscoped",
        "Private names without a scope",
        "warn",
        "Fix soon",
        "These come from your own registry and the public list does not have them. The lock file "
        "protects you while it is used. A computer that installs without it, or without your "
        "registry set, would ask the public one.",
        (_SCOPE, "Install with npm ci, which follows the lock file, and not with npm install."),
    ),
    Verdict(
        "typo",
        "One letter away from a very popular package",
        "warn",
        "Check",
        "Each of these names is almost the name of a much more used package. It may be the right "
        "one, or a slip of the hand that brings in a stranger's code.",
        (
            "Compare the name with the one on the project's own web site.",
            "If it is wrong, correct it and make the lock file again. Have someone look at the "
            "computers that installed it.",
            _RIGHT_ONE,
        ),
    ),
    Verdict(
        "new",
        "Names that appeared in the last 30 days",
        "warn",
        "Check",
        "Few people have used these packages yet, so nobody may have noticed if one is harmful.",
        (
            "Check who publishes it, and that the project's own web site points to it.",
            "If you can wait, wait a few weeks before using it.",
            _RIGHT_ONE,
        ),
    ),
    Verdict(
        "scope",
        "Scoped names that are not in public",
        "info",
        "Make sure",
        "Only the owner of a scope can publish under it, so this is the safe way to name private "
        "packages, as long as the scope is yours.",
        (
            "Check that the part before the slash is an organization or user of yours on npm.",
            "If it is not, move the packages to a scope that is.",
        ),
    ),
)
# Those a person can settle by saying that the name is the right one.
SETTLED_BY_PERSON = ("typo", "new")
