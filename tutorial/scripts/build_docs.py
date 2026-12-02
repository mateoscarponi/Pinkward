"""Check the tutorial's content and write CURRICULUM.md and COVERAGE.md from it.

The content in ``tutorial/content/`` is the single source: this script never invents text. It
fails when a slide points at a screenshot region that does not exist, a glossary term is missing,
a simulation is unknown, or an inventory item (``INVENTORY.md``) is taught nowhere.

    python tutorial/scripts/build_docs.py          # check and write
    python tutorial/scripts/build_docs.py --check  # check only (used by the test suite)
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

TUTORIAL = Path(__file__).resolve().parents[1]
CONTENT = TUTORIAL / "content"
TERM = re.compile(r"\[\[([^|\]]+)(?:\|[^\]]+)?\]\]")


def load(lang: str = "en"):
    read = lambda name: json.loads((CONTENT / lang / f"{name}.json").read_text(encoding="utf-8"))  # noqa: E731
    return read("course"), read("glossary"), read("sims")


def texts(slide: dict) -> list[str]:
    out = [
        slide.get(k, "") for k in ("title", "objective", "analogy", "action", "result", "mistake")
    ]
    out += slide.get("body", [])
    for step in slide.get("steps", []) + slide.get("hotspots", []):
        out += [step.get("title", ""), step.get("text", ""), step.get("next", "")]
    for option in slide.get("options", []):
        out += [option["title"], option["good"], option["risk"], option["when"]]
    return [t for t in out if t]


def problems(lang: str = "en") -> list[str]:
    course, glossary, sims = load(lang)
    manifest = json.loads((TUTORIAL / "media" / "captures" / "manifest.json").read_text())
    names = {g["term"].lower() for g in glossary} | {
        a.lower() for g in glossary for a in g.get("aliases", [])
    }
    modules = {m["id"]: m for m in course["modules"]}
    found = []
    for module in course["modules"]:
        for slide in module["slides"]:
            if "ref" in slide:
                mid, sid = slide["ref"].split("/")
                if not any(s.get("id") == sid for s in modules.get(mid, {}).get("slides", [])):
                    found.append(f"{module['id']}: unknown reference {slide['ref']}")
                continue
            where = f"{module['id']}/{slide['id']}"
            capture = slide.get("capture")
            if capture and capture not in manifest:
                found.append(f"{where}: no screenshot {capture}")
            marks = manifest.get(capture, {}).get("marks", {})
            for step in slide.get("steps", []) + slide.get("hotspots", []):
                if step["mark"] not in marks:
                    found.append(f"{where}: no region {step['mark']} on {capture}")
            if slide["type"] == "sim" and slide["sim"] not in sims:
                found.append(f"{where}: unknown simulation {slide['sim']}")
            for text in texts(slide):
                for term in TERM.findall(text):
                    if term.lower() not in names:
                        found.append(f"{where}: glossary term missing: {term}")
        if len(module.get("quiz", [])) < 2:
            found.append(f"{module['id']}: fewer than two quiz questions")
        for q in module.get("quiz", []):
            if sum(1 for o in q["options"] if o.get("correct")) != 1:
                found.append(f"{module['id']}: a question needs exactly one right answer")
    for sim_id, sim in sims.items():
        for step in sim["steps"]:
            capture = step.get("capture")
            if capture and step.get("target") not in manifest.get(capture, {}).get("marks", {}):
                found.append(f"simulation {sim_id}: no region {step.get('target')} on {capture}")
    covered = {item for m in course["modules"] for item in m.get("covers", [])}
    for item in inventory_ids():
        if item not in covered:
            found.append(f"inventory item {item} is not covered by any module")
    return found


def inventory_ids() -> list[str]:
    text = (TUTORIAL / "INVENTORY.md").read_text(encoding="utf-8")
    return re.findall(r"^### ([A-Z]{2}-\d+) ", text, flags=re.MULTILINE)


def inventory_titles() -> dict[str, str]:
    text = (TUTORIAL / "INVENTORY.md").read_text(encoding="utf-8")
    return dict(re.findall(r"^### ([A-Z]{2}-\d+) (.+)$", text, flags=re.MULTILINE))


def curriculum(course) -> str:
    plain = lambda s: TERM.sub(lambda m: m.group(0)[2:-2].split("|")[-1], s or "")  # noqa: E731
    lines = [
        "# Curriculum",
        "",
        "Generated from `content/en/` by `scripts/build_docs.py`; edit the content, not this file.",
        "",
        "Every module follows the same rhythm: **show** (a short video and screenshots with numbered",
        "spotlights), **do it together** (a guided simulation that checks each step), **do it alone**",
        '("Try it in Breakwater", a concrete task in the real app) and **check** (two or three',
        "questions, each answer explained). Terms in the glossary are underlined the first time.",
        "",
        "## Learning paths",
        "",
        "| Path | Minutes | Modules |",
        "|------|---------|---------|",
    ]
    titles = {m["id"]: m["title"] for m in course["modules"]}
    for path in course["paths"]:
        mods = ", ".join(titles[m] for m in path["modules"])
        lines.append(f"| {path['title']} | {path['minutes']} | {mods} |")
    lines += ["", "## Stages of the journey", ""]
    for stage in course["stages"]:
        lines.append(f"- **{stage['title']}**: " + ", ".join(titles[m] for m in stage["modules"]))
    number = 0
    for module in course["modules"]:
        if module.get("hidden"):
            heading = f"## Quick tour ({module['minutes']} minutes)"
        else:
            number += 1
            heading = f"## {number}. {module['title']} ({module['minutes']} minutes)"
        lines += ["", heading, "", module["summary"], ""]
        if module.get("video"):
            lines.append(
                f"- Video: `media/video/{module['video']}.webm`, captions in English and Spanish."
            )
        if module.get("sim"):
            lines.append(f"- Guided simulation: `{module['sim']}`.")
        lines.append(f"- Try it in Breakwater: `{module['try']['path']}`: {module['try']['task']}")
        lines.append("")
        for k, slide in enumerate(module["slides"], 1):
            if "ref" in slide:
                lines.append(f"{k}. Reuses slide `{slide['ref']}`.")
                continue
            lines.append(f"### {k}. {plain(slide['title'])} ({slide['type']})")
            lines.append("")
            for label, key in (
                ("Learning goal", "objective"),
                ("Analogy", "analogy"),
                ("The learner", "action"),
                ("Result", "result"),
                ("Typical mistake", "mistake"),
            ):
                if slide.get(key):
                    lines.append(f"- **{label}:** {plain(slide[key])}")
            for paragraph in slide.get("body", []):
                lines.append(f"- **Text:** {plain(paragraph)}")
            for step in slide.get("steps", []) + slide.get("hotspots", []):
                lines.append(
                    f"- **{step['title']}** ({slide.get('capture')} > {step['mark']}): {plain(step['text'])}"
                )
            for option in slide.get("options", []):
                lines.append(
                    f"- **{option['title']}**: {plain(option['good'])} Risk: {plain(option['risk'])} When: {plain(option['when'])}"
                )
            lines.append("")
        lines.append("**Quiz**")
        lines.append("")
        for q in module["quiz"]:
            right = next(o for o in q["options"] if o.get("correct"))
            lines.append(f"- {q['q']} → {right['text']}")
    return "\n".join(lines) + "\n"


def coverage(course) -> str:
    titles = inventory_titles()
    by_item: dict[str, list[str]] = {}
    number = 0
    for module in course["modules"]:
        if module.get("hidden"):
            continue
        number += 1
        for item in module.get("covers", []):
            parts = [f"{number}. {module['title']}"]
            if module.get("video"):
                parts.append(f"video `{module['video']}`")
            by_item.setdefault(item, []).append(" · ".join(parts))
    lines = [
        "# Coverage",
        "",
        "Every item of `INVENTORY.md` and where the tutorial teaches it. Generated by",
        "`scripts/build_docs.py`, which fails if an item is not covered.",
        "",
        "| Item | Inventory entry | Module and video |",
        "|------|-----------------|------------------|",
    ]
    for item in inventory_ids():
        lines.append(f"| {item} | {titles[item]} | {'; '.join(by_item.get(item, ['—']))} |")
    lines += [
        "",
        "Slide-level detail (which spotlight, hotspot, comparison or simulation) is in",
        "`CURRICULUM.md`: each step names its screenshot and region.",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    found = problems("en")
    if (CONTENT / "es" / "course.json").exists():
        found += [f"[es] {p}" for p in problems("es")]
    for problem in found:
        print(problem, file=sys.stderr)
    if found:
        return 1
    if "--check" not in argv:
        course, _, _ = load("en")
        (TUTORIAL / "CURRICULUM.md").write_text(curriculum(course), encoding="utf-8")
        (TUTORIAL / "COVERAGE.md").write_text(coverage(course), encoding="utf-8")
        print("CURRICULUM.md and COVERAGE.md written.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
