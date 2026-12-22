"""The checks every answer must pass before it is shown, from any provider (ADR 0013).

They are also the evals: CI runs them over recorded answers and over the offline provider's
draft for every entry of the knowledge base.

1. ``shape``: at least one sentence that explains and one step; at most 12 steps; no empty or
   overlong item.
2. ``citations``: every item cites at least one source, and only sources that exist.
3. ``fix``: the steps cite the knowledge base's steps, including its first one (the primary fix).
4. ``commands``: text between backticks, and anything that reads like a shell command (a prompt,
   ``sudo``, flags, pipes, redirections, system paths, a package to install), appears word for
   word, and whole, in a source.
5. ``facts``: every weakness identifier (CVE) and every web address, with or without https://,
   appears in a source.

Text from outside never vouches for anything. What a service says of itself (a product name can
be the title of a web page) stands in a source between « and »: checks 4 and 5 read the sources
without it, so a command or an address copied from a page's title fails like an invented one.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

PARTS = ("summary", "why", "steps")
MAX_STEPS = 12
MAX_ITEMS = 8
MAX_TEXT = 700

BACKTICKS = re.compile(r"`([^`\n]+)`")
SHELL = (
    re.compile(r"(?m)^\s*(?:\$|#|>|PS>)\s+\S+"),  # a prompt at the start of a line
    re.compile(r"\bsudo\b"),
    re.compile(r"(?<![\w-])--?[A-Za-z][\w-]*"),  # a flag after a space: -A, --dport
    re.compile(r"\s\|\s*\S+"),  # a pipe
    re.compile(r"&&|\|\|"),
    re.compile(r"(?<![\w>])>>?\s*[/~.\w][\w./~-]*"),  # a redirection
    re.compile(r"(?<![\w.])/(?:etc|usr|var|opt|home|bin|sbin|tmp|root)/[\w./-]*"),
    re.compile(r"\b[A-Za-z]:\\[\w\\.-]+"),
    re.compile(
        r"\b(?:chmod|chown|iptables|nft|ufw|firewall-cmd|netsh|systemctl|apt-get|apt|yum|dnf|"
        r"pip|npm|kubectl|docker|redis-cli|mongosh|psql|mysql|openssl|curl|wget|nmap|"
        r"powershell|reg)\s+(?!\d[\d.]*\b)\S+"  # a product and its version are no command
    ),
)
CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
URL = re.compile(r"https?://[^\s)\]>\"'`]+", re.IGNORECASE)
# What a package tool would fetch and run, up to the name of the package or image.
INSTALL = re.compile(
    r"\b(?:pip3?|pipx|uv|npm|npx|pnpm|yarn|gem|cargo|go|brew|choco|winget|apt|apt-get|yum|dnf|apk|"
    r"snap|docker|podman|helm|kubectl)\s+(?:(?:pip|image|repo)\s+)?"
    r"(?:install|add|get|pull|run|exec|apply|create|i)\b(?:\s+--?\S+)*\s+[^\s,;()`]+",
    re.IGNORECASE,
)
# A web address written without https:// is still an invented place to go.
HOST = re.compile(
    r"(?<![\w@/.\-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+"
    r"(?:com|net|org|io|dev|app|sh|xyz|info|co|ai|me|site|online|top|cloud|download|link|ru|cn)\b"
    r"(?:/[^\s)\]>\"'`]*)?",
    re.IGNORECASE,
)


# What whoever runs the tested service wrote, as ``assistant.context`` marks it in a source.
OUTSIDE = re.compile(r"«[^»]*»")


def reads_like_an_order(text: str) -> bool:
    """Whether ``text`` holds anything the checks would need a source for: a command, a path, a
    flag, a weakness identifier or a web address. Such text from outside is left out of the
    sources altogether."""
    return bool(command_like(text) or CVE.search(text) or URL.search(text) or HOST.search(text))


def _vouching(sources: list[dict]) -> str:
    """The text of the sources that may vouch for a command or a fact: all of it but what came
    from outside."""
    return " ".join(OUTSIDE.sub(" ", source.get("text", "")) for source in sources)


@dataclass(frozen=True)
class Check:
    id: str
    name: str
    passed: bool
    detail: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


def _normal(text: str) -> str:
    return " ".join(str(text).lower().split())


def _appears(value: str, haystack: str) -> bool:
    """Whether ``value`` is in a source as a whole: "pip install app" is not in "pip install
    apple", and a shortened address is not the address."""
    value = _normal(value).rstrip(".,;:/")
    pattern = r"(?<![\w.\-])" + re.escape(value) + r"(?![\w\-]|\.\w)"
    return re.search(pattern, haystack) is not None


def normalize(answer) -> tuple[dict, list[str]]:
    """The answer as three lists of {text, sources}, and what was wrong with its shape."""
    problems = []
    if not isinstance(answer, dict):
        return {part: [] for part in PARTS}, ["The answer is not an object."]
    clean = {}
    for part in PARTS:
        items = answer.get(part)
        if not isinstance(items, list):
            problems.append(f'"{part}" is missing.')
            items = []
        kept = []
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("text"), str):
                problems.append(f'An item of "{part}" has no text.')
                continue
            sources = item.get("sources")
            sources = [str(s).strip() for s in sources] if isinstance(sources, list) else []
            kept.append({"text": " ".join(item["text"].split()), "sources": sources})
        clean[part] = kept
    return clean, problems


def run(
    answer: dict,
    *,
    sources: list[dict],
    steps: list[str],
    references: list[dict] = (),
) -> list[Check]:
    """Run every check. ``sources`` are the numbered sources ({id, text, ...}) the provider saw,
    ``steps`` the ids of the knowledge base's steps in order."""
    clean, problems = normalize(answer)
    return [
        _shape(clean, problems),
        _citations(clean, {source["id"] for source in sources}),
        _fix(clean, steps),
        _commands(clean, sources),
        _facts(clean, sources, references),
    ]


def passed(checks: list[Check]) -> bool:
    return all(check.passed for check in checks)


def _items(clean: dict):
    for part in PARTS:
        for item in clean[part]:
            yield part, item


def _shape(clean: dict, problems: list[str]) -> Check:
    problems = list(problems)
    if not clean["summary"]:
        problems.append("Nothing explains what is going on.")
    if not clean["why"]:
        problems.append("Nothing says why it has this priority.")
    if not clean["steps"]:
        problems.append("There are no steps.")
    if len(clean["steps"]) > MAX_STEPS:
        problems.append(f"{len(clean['steps'])} steps: at most {MAX_STEPS}.")
    for part in ("summary", "why"):
        if len(clean[part]) > MAX_ITEMS:
            problems.append(f'"{part}" has {len(clean[part])} items: at most {MAX_ITEMS}.')
    for part, item in _items(clean):
        if not item["text"]:
            problems.append(f'An item of "{part}" is empty.')
        elif len(item["text"]) > MAX_TEXT:
            problems.append(f'An item of "{part}" is longer than {MAX_TEXT} characters.')
    return Check("shape", "Complete and readable", not problems, " ".join(problems[:4]))


def _citations(clean: dict, known: set[str]) -> Check:
    uncited, unknown = 0, set()
    for _, item in _items(clean):
        if not item["sources"]:
            uncited += 1
        unknown |= {source for source in item["sources"] if source not in known}
    problems = []
    if uncited:
        problems.append(f"Items that cite no source: {uncited}.")
    if unknown:
        problems.append(f"Unknown sources: {', '.join(sorted(unknown)[:5])}.")
    return Check("citations", "Every sentence cites its sources", not problems, " ".join(problems))


def _fix(clean: dict, steps: list[str]) -> Check:
    if not steps:
        return Check("fix", "Follows the knowledge base's fix", True, "The entry has no steps.")
    cited = {source for item in clean["steps"] for source in item["sources"]}
    if not cited & set(steps):
        return Check(
            "fix",
            "Follows the knowledge base's fix",
            False,
            "No step rests on the knowledge base's steps.",
        )
    if steps[0] not in cited:
        return Check(
            "fix",
            "Follows the knowledge base's fix",
            False,
            f"The primary fix ({steps[0]}, the knowledge base's first step) is missing.",
        )
    return Check("fix", "Follows the knowledge base's fix", True)


def command_like(text: str) -> list[str]:
    """The parts of ``text`` that read like commands, paths or flags."""
    found = [match.group(1) for match in BACKTICKS.finditer(text)]
    plain = BACKTICKS.sub(" ", text)
    for pattern in (INSTALL, *SHELL):
        found += [match.group(0).strip() for match in pattern.finditer(plain)]
    return [item for item in found if item]


def _known_command(snippet: str, haystack: str) -> bool:
    # Flags and paths start with a sign, so only their end is checked.
    if not snippet[:1].isalnum():
        value = _normal(snippet).rstrip(".,;:")
        return re.search(re.escape(value) + r"(?![\w\-])", haystack) is not None
    return _appears(snippet, haystack)


def _commands(clean: dict, sources: list[dict]) -> Check:
    haystack = _normal(_vouching(sources))
    invented = []
    for _, item in _items(clean):
        for snippet in command_like(item["text"]):
            if snippet not in invented and not _known_command(snippet, haystack):
                invented.append(snippet)
    detail = f"Not in any source: {'; '.join(invented[:4])}." if invented else ""
    return Check("commands", "No invented commands", not invented, detail)


def _facts(clean: dict, sources: list[dict], references) -> Check:
    haystack = _normal(
        _vouching(sources)
        + " "
        + " ".join(reference.get("url", "") for reference in references or ())
    )
    unknown = []
    for _, item in _items(clean):
        text = item["text"]
        for pattern in (CVE, URL, HOST):
            for match in pattern.finditer(text):
                value = match.group(0).rstrip(".,;:")
                # A bare host counts as known when a source has it inside a full address.
                bare = pattern is HOST
                known = (
                    re.search(r"(?<![\w\-])" + re.escape(_normal(value)), haystack)
                    if bare
                    else _appears(value, haystack)
                )
                if not known and value not in unknown:
                    unknown.append(value)
            text = URL.sub(" ", text) if pattern is URL else text
    detail = f"Not in any source: {', '.join(unknown[:4])}." if unknown else ""
    return Check("facts", "No invented weaknesses or links", not unknown, detail)
