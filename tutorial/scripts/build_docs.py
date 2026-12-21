"""Check the tutorial's content and write CURRICULUM.md and COVERAGE.md from it.

The content in ``tutorial/content/`` is the single source: this script never invents text. It
fails when

* a slide points at a screenshot region that does not exist, a glossary term or a practice is
  unknown, or an inventory item (``INVENTORY.md``) is taught nowhere;
* the English and the Spanish content differ in structure, or a Spanish text translates a label
  that the app shows in English;
* a text breaks the plain-language rules: titles of at most six words, blocks of at most two
  sentences of at most fifteen words, and every acronym linked to the glossary the first time a
  lesson, a practice or a glossary entry uses it;
* a lesson's video, poster, captions, chapters or transcript is missing, or an old one is left.

Markup in the content: ``[[term]]`` or ``[[term|shown words]]`` opens the glossary, and
``{{Label}}`` is a label exactly as the app shows it. A slide with a ``path`` gets its own "Try it in
Pinkward" link, for lessons that show several screens.

    python tutorial/scripts/build_docs.py             # check and write
    python tutorial/scripts/build_docs.py --check     # check only
    python tutorial/scripts/build_docs.py --no-media  # skip the video files while writing
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path

TUTORIAL = Path(__file__).resolve().parents[1]
CONTENT = TUTORIAL / "content"
MEDIA = TUTORIAL / "media"
LANGS = ("en", "es")
LINK = re.compile(r"\[\[([^|\]]+)(?:\|([^\]]+))?\]\]")
LABEL = re.compile(r"\{\{([^}]+)\}\}")
# The application's five meaning colours (docs/colors.md); groups without a colour in the menu use
# graphite ("neutral"), never a colour that means something else.
TONES = {"red", "amber", "blue", "gray", "green"}
GROUP_TONES = TONES | {"neutral"}
SLIDES = {"intro", "spotlight", "hotspots", "text", "compare", "whatif", "sim"}
STEPS = {"choice", "click", "dns", "accept", "probe", "files", "hash", "chain", "grant", "done"}
INTRO = ("idea", "like", "touch", "after", "mistake")
MAX_TITLE_WORDS = 6
MAX_SENTENCES = 2
MAX_SENTENCE_WORDS = 15
ACRONYM = re.compile(r"(?<![\w&])[A-Z][A-Z0-9&]*[A-Z0-9](?![\w&])")
# Not acronyms: the colours of TLP, stand-ins such as [ADDRESS-1], AS numbers and S1, S2...
NOT_ACRONYMS = {"CLEAR", "GREEN", "AMBER", "RED", "STRICT"}
NOT_WORDS = re.compile(r"\[[A-Z0-9_-]+\]|\bAS\d+\b|\bS\d+\b")
# Keys whose values are identifiers, numbers or data: the same in every language.
SAME = {
    "id", "type", "capture", "mark", "target", "tone", "sim", "video", "group", "ref", "path",
    "screen", "lessons", "covers", "minutes", "best", "correct", "hidden", "answer", "name",
    "value", "files", "line", "content", "lesson", "maxDays", "longDays", "members", "version",
}  # fmt: skip
MAX_MARKS = 5
QUOTE = '"'


def load(lang: str = "en"):
    def read(name):
        return json.loads((CONTENT / lang / f"{name}.json").read_text(encoding="utf-8"))

    return read("course"), read("glossary"), read("sims")


def manifest() -> dict:
    return json.loads((MEDIA / "captures" / "manifest.json").read_text(encoding="utf-8"))


def plain(text: str, quote: str = "") -> str:
    text = LINK.sub(lambda m: m.group(2) or m.group(1), text or "")
    return LABEL.sub(lambda m: f"{quote}{m.group(1)}{quote}", text)


def word_count(text: str) -> int:
    return sum(1 for token in text.split() if re.search(r"\w", token))


def sentences(text: str) -> list[str]:
    return [s for s in re.split(r"(?<=[.!?])\s+", text.strip()) if s]


# Where the words are --------------------------------------------------------------------------
# Each block is (where, kind, text). Kinds: "title" (at most six words), "prose" (the sentence
# rules and the acronym rule) and "label" (an app label: neither).


def slide_blocks(slide: dict, where: str) -> Iterator[tuple[str, str, str]]:
    yield f"{where}.title", "title", slide.get("title", "")
    if slide["type"] == "intro":
        for key in INTRO:
            yield f"{where}.{key}", "prose", slide.get(key, "")
        return
    yield f"{where}.lead", "prose", slide.get("lead", "")
    yield from ((f"{where}.body", "prose", text) for text in slide.get("body", []))
    for k, step in enumerate(slide.get("steps", []) + slide.get("hotspots", []), 1):
        yield f"{where}.step{k}.title", "title", step["title"]
        yield f"{where}.step{k}", "prose", step["text"]
    for k, point in enumerate(slide.get("points", []), 1):
        yield f"{where}.point{k}.label", "title", point.get("label", "")
        yield f"{where}.point{k}", "prose", point["text"]
    for k, option in enumerate(slide.get("options", []), 1):
        yield f"{where}.option{k}.title", "title", option["title"]
        yield f"{where}.option{k}", "prose", option["text"]
        yield f"{where}.option{k}.when", "prose", option.get("when", "")
    for k, case in enumerate(slide.get("cases", []), 1):
        yield f"{where}.case{k}.if", "prose", case["if"]
        yield f"{where}.case{k}.then", "prose", case["then"]
    for key in ("tip", "warn"):
        yield f"{where}.{key}", "prose", slide.get(key, "")
    yield from ((f"{where}.more", "prose", text) for text in slide.get("more", []))


def lesson_blocks(lesson: dict, lessons: dict) -> Iterator[tuple[str, str, str]]:
    where = lesson["id"]
    yield f"{where}.title", "title", lesson["title"]
    yield f"{where}.short", "title", lesson.get("short", "")
    yield f"{where}.summary", "prose", lesson.get("summary", "")
    for slide in lesson["slides"]:
        if "ref" in slide:
            other, slide_id = slide["ref"].split("/")
            found = next(
                (s for s in lessons.get(other, {}).get("slides", []) if s.get("id") == slide_id),
                None,
            )
            if found:
                yield from slide_blocks(found, f"{where}/{slide['ref']}")
            continue
        yield from slide_blocks(slide, f"{where}/{slide['id']}")
    if lesson.get("try"):
        yield f"{where}.try", "prose", lesson["try"].get("task", "")
    quiz = lesson.get("quiz")
    if quiz:
        yield f"{where}.quiz", "prose", quiz["q"]
        for k, option in enumerate(quiz["options"], 1):
            yield f"{where}.quiz.option{k}", "prose", option["text"]
            yield f"{where}.quiz.option{k}.why", "prose", option["why"]


def sim_blocks(sim_id: str, sim: dict) -> Iterator[tuple[str, str, str]]:
    where = f"practice {sim_id}"
    yield f"{where}.title", "title", sim["title"]
    yield f"{where}.intro", "prose", sim["intro"]
    for k, step in enumerate(sim["steps"], 1):
        at = f"{where}.step{k}"
        yield at, "prose", step.get("text", "")
        yield f"{at}.hint", "prose", step.get("hint", "")
        for j, option in enumerate(step.get("options", []), 1):
            yield f"{at}.option{j}", "prose", option["text"]
            yield f"{at}.option{j}.why", "prose", option["why"]
        for node in step.get("nodes", []):
            yield f"{at}.{node['id']}", "label", node["label"]
            yield f"{at}.{node['id']}.why", "prose", node["why"]
        for chain in step.get("chains", []):
            yield f"{at}.chain", "label", chain["name"]
        for level in step.get("levels", []):
            yield f"{at}.{level['id']}", "label", level["label"]
            yield f"{at}.{level['id']}.help", "prose", level["help"]
        for key in ("wrongLevel", "long", "ok", "right", "wrong"):
            yield f"{at}.{key}", "prose", step.get(key, "")


def units(course: dict, glossary: list, sims: dict) -> Iterator[tuple[str, list, set]]:
    """Every group of texts that is read on its own: (name, blocks, acronyms already known)."""
    lessons = {lesson["id"]: lesson for lesson in course["lessons"]}
    for group in course["groups"]:
        blocks = [
            (f"group {group['id']}.title", "title", group["title"]),
            (f"group {group['id']}.short", "title", group.get("short", "")),
            (f"group {group['id']}.summary", "prose", group.get("summary", "")),
        ]
        yield f"group {group['id']}", blocks, set()
    for lesson in course["lessons"]:
        yield lesson["id"], list(lesson_blocks(lesson, lessons)), set()
    for kind in ("paths", "whatsnew"):
        for k, item in enumerate(course.get(kind, []), 1):
            name = f"{kind} {item.get('id', k)}"
            yield (
                name,
                [(f"{name}.title", "title", item["title"]), (name, "prose", item["text"])],
                set(),
            )
    for sim_id, sim in sims.items():
        yield f"practice {sim_id}", list(sim_blocks(sim_id, sim)), set()
    for entry in glossary:
        own = {entry["term"], *entry.get("aliases", [])}
        known = {a for name in own for a in ACRONYM.findall(name)}
        yield (
            f"glossary {entry['term']}",
            [(f"glossary {entry['term']}", "prose", entry["def"])],
            known,
        )


def language_problems(course: dict, glossary: list, sims: dict) -> list[str]:
    found = []
    for _unit, blocks, known in units(course, glossary, sims):
        for where, kind, text in blocks:
            if not text:
                continue
            if kind == "title":
                if word_count(plain(text)) > MAX_TITLE_WORDS:
                    found.append(f"{where}: more than {MAX_TITLE_WORDS} words in a title")
                continue
            if kind != "prose":
                continue
            parts = sentences(plain(text))
            if len(parts) > MAX_SENTENCES:
                found.append(f"{where}: more than {MAX_SENTENCES} sentences")
            for part in parts:
                if word_count(part) > MAX_SENTENCE_WORDS:
                    found.append(f"{where}: more than {MAX_SENTENCE_WORDS} words: {part!r}")
            linked = {
                a for m in LINK.finditer(text) for a in ACRONYM.findall(m.group(2) or m.group(1))
            }
            bare = NOT_WORDS.sub(" ", LABEL.sub(" ", LINK.sub(" ", text)))
            for acronym in ACRONYM.findall(bare):
                if acronym in NOT_ACRONYMS or acronym in known or acronym in linked:
                    continue
                found.append(f"{where}: {acronym} needs a glossary link the first time")
                known.add(acronym)
            known |= linked
    return found


# Structure ------------------------------------------------------------------------------------


def glossary_names(glossary: list) -> set[str]:
    return {g["term"].lower() for g in glossary} | {
        a.lower() for g in glossary for a in g.get("aliases", [])
    }


def problems(lang: str = "en") -> list[str]:
    course, glossary, sims = load(lang)
    regions = manifest()
    names = glossary_names(glossary)
    inventory = set(inventory_ids())
    found = []

    def region(where, capture, mark):
        if capture not in regions:
            found.append(f"{where}: no screenshot {capture}")
        elif mark not in regions[capture]["marks"]:
            found.append(f"{where}: no region {mark} on {capture}")

    lessons = {}
    for lesson in course["lessons"]:
        if lesson["id"] in lessons:
            found.append(f"{lesson['id']}: two lessons with the same id")
        lessons[lesson["id"]] = lesson
    groups = {group["id"]: group for group in course["groups"]}
    listed = [lesson_id for group in course["groups"] for lesson_id in group["lessons"]]
    for group in course["groups"]:
        if group.get("tone") not in GROUP_TONES:
            found.append(f"group {group['id']}: unknown tone {group.get('tone')}")
        for lesson_id in group["lessons"]:
            if lessons.get(lesson_id, {}).get("group") != group["id"]:
                found.append(
                    f"group {group['id']}: lists {lesson_id}, which is not one of its lessons"
                )
    used_sims = set()
    for lesson in course["lessons"]:
        lid = lesson["id"]
        if lesson.get("group") not in groups:
            found.append(f"{lid}: unknown group {lesson.get('group')}")
        if not lesson.get("hidden"):
            if listed.count(lid) != 1:
                found.append(f"{lid}: not listed exactly once in the groups")
            if not lesson["slides"] or lesson["slides"][0].get("type") != "intro":
                found.append(f"{lid}: the first slide says what the screen is for (type intro)")
            if not lesson.get("try", {}).get("task") or not lesson["try"].get("path"):
                found.append(f'{lid}: no task for "Try it in Pinkward"')
            quiz = lesson.get("quiz")
            if not quiz or sum(1 for o in quiz["options"] if o.get("correct")) != 1:
                found.append(f"{lid}: the quick check needs exactly one right answer")
            elif any(not o.get("why") for o in quiz["options"]):
                found.append(f"{lid}: every answer of the quick check explains why")
        for item in lesson.get("covers", []):
            if item not in inventory:
                found.append(f"{lid}: covers unknown inventory item {item}")
        if lesson.get("sim"):
            used_sims.add(lesson["sim"])
        seen = set()
        for slide in lesson["slides"]:
            if "ref" in slide:
                other, slide_id = slide["ref"].split("/")
                if not any(
                    s.get("id") == slide_id for s in lessons.get(other, {}).get("slides", [])
                ):
                    found.append(f"{lid}: unknown reference {slide['ref']}")
                continue
            where = f"{lid}/{slide.get('id')}"
            if slide.get("id") in seen:
                found.append(f"{where}: two slides with the same id")
            seen.add(slide.get("id"))
            kind = slide.get("type")
            if kind not in SLIDES:
                found.append(f"{where}: unknown slide type {kind}")
                continue
            if kind == "intro" and not all(slide.get(key) for key in INTRO):
                found.append(
                    f"{where}: an intro says the idea, a comparison, what you touch, what you see and the usual mistake"
                )
            if kind not in {"intro", "sim"} and not slide.get("lead"):
                found.append(f"{where}: every slide needs a lead sentence")
            if slide.get("tip") and slide.get("warn"):
                found.append(f"{where}: one tip or one warning, not both")
            marks = slide.get("steps", []) + slide.get("hotspots", [])
            if len(marks) > MAX_MARKS:
                found.append(f"{where}: more than {MAX_MARKS} numbered spots on one screenshot")
            for step in marks:
                region(where, slide.get("capture"), step["mark"])
            for item in slide.get("options", []) + slide.get("points", []) + slide.get("cases", []):
                if item.get("tone") and item["tone"] not in TONES:
                    found.append(f"{where}: unknown tone {item['tone']}")
            if kind == "compare" and sum(1 for o in slide["options"] if o.get("best")) > 1:
                found.append(f"{where}: at most one option is the best")
            if kind == "sim":
                used_sims.add(slide["sim"])
                if slide["sim"] not in sims:
                    found.append(f"{where}: unknown practice {slide['sim']}")
    for path in course.get("paths", []):
        for lesson_id in path["lessons"]:
            if lesson_id not in lessons:
                found.append(f"path {path['id']}: unknown lesson {lesson_id}")
    for item in course.get("whatsnew", []):
        if item["lesson"] not in lessons:
            found.append(f"what's new: unknown lesson {item['lesson']}")
    for sim_id, sim in sims.items():
        where = f"practice {sim_id}"
        if sim_id not in used_sims:
            found.append(f"{where}: no lesson uses it")
        if not sim["steps"] or sim["steps"][-1]["type"] != "done":
            found.append(f"{where}: the last step says what you achieved (type done)")
        for k, step in enumerate(sim["steps"], 1):
            at = f"{where} step {k}"
            if step["type"] not in STEPS:
                found.append(f"{at}: unknown step type {step['type']}")
            if step["type"] in {"click", "done"}:
                region(at, step.get("capture"), step.get("target"))
            if (
                step["type"] == "choice"
                and sum(1 for o in step["options"] if o.get("correct")) != 1
            ):
                found.append(f"{at}: a choice needs exactly one right answer")
            if step["type"] == "chain":
                ids = {node["id"] for node in step["nodes"]}
                if sum(1 for node in step["nodes"] if node.get("correct")) != 1:
                    found.append(f"{at}: a chain needs exactly one right answer")
                for chain in step["chains"]:
                    if not set(chain["members"]) <= ids:
                        found.append(f"{at}: a chain names a problem that is not on the map")
            if step["type"] == "grant" and step["answer"] not in {
                lv["id"] for lv in step["levels"]
            }:
                found.append(f"{at}: the right level is not one of the levels")
            if step["type"] == "files" and step["answer"] not in step["files"]:
                found.append(f"{at}: the right file is not in the list")
    texts = [text for _u, blocks, _k in units(course, glossary, sims) for _w, _t, text in blocks]
    for text in texts:
        for match in LINK.finditer(text or ""):
            if match.group(1).strip().lower() not in names:
                found.append(f"glossary term missing: {match.group(1)}")
    terms = [g["term"].lower() for g in glossary]
    aliases = [a.lower() for g in glossary for a in g.get("aliases", [])]
    for name in sorted({n for n in terms + aliases if (terms + aliases).count(n) > 1}):
        found.append(f"glossary: {name} names more than one entry")
    covered = {item for lesson in course["lessons"] for item in lesson.get("covers", [])}
    for item in inventory_ids():
        if item not in covered:
            found.append(f"inventory item {item} is not covered by any lesson")
    found += language_problems(course, glossary, sims)
    return sorted(set(found), key=found.index)


def compare(en, es, where: str, found: list) -> None:
    if type(en) is not type(es):
        found.append(f"{where}: different kinds of value")
    elif isinstance(en, dict):
        if set(en) != set(es):
            found.append(f"{where}: keys differ: {sorted(set(en) ^ set(es))}")
        for key in en.keys() & es.keys():
            nested = isinstance(en[key], list) and any(isinstance(v, dict) for v in en[key])
            if key in SAME and not nested and en[key] != es[key]:
                found.append(f"{where}.{key}: differs between English and Spanish")
            elif key not in SAME or nested:
                compare(en[key], es[key], f"{where}.{key}", found)
    elif isinstance(en, list):
        if len(en) != len(es):
            found.append(f"{where}: {len(en)} items in English, {len(es)} in Spanish")
        for k, (a, b) in enumerate(zip(en, es, strict=False)):
            compare(a, b, f"{where}[{k}]", found)
    elif isinstance(en, str):
        if bool(en.strip()) != bool(es.strip()):
            found.append(f"{where}: empty in one language")
        if sorted(LABEL.findall(en)) != sorted(LABEL.findall(es)):
            found.append(f"{where}: the app's labels differ between English and Spanish")
    elif en != es:
        found.append(f"{where}: differs between English and Spanish")


def equivalence() -> list[str]:
    """The Spanish content has the same structure as the English one."""
    en, es = load("en"), load("es")
    found: list[str] = []
    compare(en[0], es[0], "course", found)
    compare(en[2], es[2], "practices", found)
    if len(en[1]) != len(es[1]):
        found.append(f"glossary: {len(en[1])} terms in English, {len(es[1])} in Spanish")
    return found


def media_problems() -> list[str]:
    """Every lesson's video has its poster, captions, chapters and transcript, and nothing else."""
    course, _, _ = load("en")
    found = []
    videos = {lesson["video"] for lesson in course["lessons"] if lesson.get("video")}
    captions = CONTENT / "captions"
    for video in sorted(videos):
        for path in (MEDIA / "video" / f"{video}.webm", MEDIA / "video" / f"{video}.jpg"):
            if not path.exists():
                found.append(f"video {video}: missing {path.name}")
        for lang in LANGS:
            for name in (
                f"{video}.{lang}.vtt",
                f"{video}.chapters.{lang}.vtt",
                f"{video}.{lang}.txt",
            ):
                path = captions / name
                if not path.exists():
                    found.append(f"video {video}: missing captions/{name}")
                elif name.endswith(".vtt") and not path.read_text(encoding="utf-8").startswith(
                    "WEBVTT"
                ):
                    found.append(f"video {video}: captions/{name} is not WebVTT")
    for path in sorted((MEDIA / "video").glob("*")):
        if path.stem not in videos:
            found.append(f"media/video/{path.name} belongs to no lesson")
    for path in sorted(captions.glob("*")):
        if path.name.split(".")[0] not in videos:
            found.append(f"captions/{path.name} belongs to no lesson")
    for capture in manifest():
        if not (MEDIA / "captures" / f"{capture}.jpg").exists():
            found.append(f"screenshot {capture}.jpg is missing")
    return found


def inventory_ids() -> list[str]:
    text = (TUTORIAL / "INVENTORY.md").read_text(encoding="utf-8")
    return re.findall(r"^### ([A-Z]{2}-\d+) ", text, flags=re.MULTILINE)


def inventory_titles() -> dict[str, str]:
    text = (TUTORIAL / "INVENTORY.md").read_text(encoding="utf-8")
    return dict(re.findall(r"^### ([A-Z]{2}-\d+) (.+)$", text, flags=re.MULTILINE))


# The documents --------------------------------------------------------------------------------


def numbered(course: dict) -> dict[str, str]:
    """The number each visible lesson has in the menu of the tutorial: 2.3 and so on."""
    out = {}
    for g, group in enumerate(course["groups"], 1):
        for k, lesson_id in enumerate(group["lessons"], 1):
            out[lesson_id] = f"{g}.{k}"
    return out


def slide_lines(slide: dict) -> list[str]:
    def p(text):
        return plain(text, QUOTE)

    lines = [f"- **{p(slide['title'])}** ({slide['type']})"]
    if slide["type"] == "intro":
        for key, label in zip(
            INTRO, ("Idea", "Like", "You touch", "You see", "Usual mistake"), strict=True
        ):
            lines.append(f"  - {label}: {p(slide[key])}")
        return lines
    if slide["type"] == "sim":
        lines[0] += f": practice `{slide['sim']}`"
        return lines
    if slide.get("lead"):
        lines.append(f"  - {p(slide['lead'])}")
    lines += [f"  - {p(text)}" for text in slide.get("body", [])]
    for point in slide.get("points", []):
        tone = f" ({point['tone']})" if point.get("tone") else ""
        lines.append(f"  - {p(point.get('label', ''))}{tone}: {p(point['text'])}")
    for step in slide.get("steps", []) + slide.get("hotspots", []):
        lines.append(
            f"  - `{slide['capture']} > {step['mark']}` {p(step['title'])}: {p(step['text'])}"
        )
    for option in slide.get("options", []):
        best = " (best)" if option.get("best") else ""
        when = f" When: {p(option['when'])}" if option.get("when") else ""
        lines.append(f"  - {p(option['title'])}{best}: {p(option['text'])}{when}")
    for case in slide.get("cases", []):
        lines.append(f"  - What if {p(case['if'])} {p(case['then'])}")
    for key, label in (("tip", "Tip"), ("warn", "Watch out")):
        if slide.get(key):
            lines.append(f"  - {label}: {p(slide[key])}")
    lines += [f"  - More: {p(text)}" for text in slide.get("more", [])]
    if slide.get("path"):
        lines.append(f"  - Try it in Pinkward: `{slide['path']}`")
    return lines


def curriculum(course: dict) -> str:
    lessons = {lesson["id"]: lesson for lesson in course["lessons"]}
    number = numbered(course)
    lines = [
        "# Curriculum",
        "",
        "Generated from `content/en/` by `scripts/build_docs.py`; edit the content, not this file.",
        "",
        "The course follows the app's menu: each group of the menu is a module with the group's",
        "colour, and each screen is a lesson. Every lesson keeps the same rhythm: what the screen is",
        "for (an idea, an everyday comparison, what you touch, what you see after and the usual",
        "mistake), a short video, screenshots with numbered spots, a guided practice where it helps,",
        'a task in the real app ("Try it in Pinkward") and one question. Each module ends with a',
        "quiz made of its lessons' questions. Words in the glossary open a short definition, and",
        "labels in quotes are written exactly as the app shows them.",
        "",
        "## Modules",
        "",
        "| # | Module | Colour | Lessons | Minutes |",
        "|---|--------|--------|---------|---------|",
    ]
    for g, group in enumerate(course["groups"], 1):
        titles = ", ".join(lessons[i]["title"] for i in group["lessons"])
        minutes = sum(lessons[i]["minutes"] for i in group["lessons"])
        lines.append(f"| {g} | {group['title']} | {group['tone']} | {titles} | {minutes} |")
    lines += [
        "",
        "## Paths",
        "",
        "| Path | For | Lessons | Minutes |",
        "|------|-----|---------|---------|",
    ]
    for path in course["paths"]:
        minutes = sum(lessons[i]["minutes"] for i in path["lessons"])
        listed = ", ".join(number.get(i, lessons[i]["title"]) for i in path["lessons"])
        lines.append(f"| {path['title']} | {plain(path['text'])} | {listed} | {minutes} |")
    lines += ["", "## What's new", ""]
    for item in course["whatsnew"]:
        lines.append(f"- **{item['title']}** ({number[item['lesson']]}): {plain(item['text'])}")
    for g, group in enumerate(course["groups"], 1):
        lines += ["", f"## {g}. {group['title']} ({group['tone']})", "", plain(group["summary"])]
        for lesson_id in group["lessons"]:
            lesson = lessons[lesson_id]
            lines += [
                "",
                f"### {number[lesson_id]} {lesson['title']} ({lesson['minutes']} min)",
                "",
            ]
            lines.append(plain(lesson["summary"], QUOTE))
            lines.append("")
            if lesson.get("screen"):
                lines.append(f"- Screen: {lesson['screen']}")
            if lesson.get("video"):
                lines.append(
                    f"- Video: `media/video/{lesson['video']}.webm`, captions in English and Spanish"
                )
            if lesson.get("sim"):
                lines.append(f"- Practice: `{lesson['sim']}`")
            task = plain(lesson["try"]["task"], QUOTE)
            lines.append(f"- Try it in Pinkward: `{lesson['try']['path']}`: {task}")
            lines.append(f"- Inventory: {', '.join(lesson['covers'])}")
            lines.append("")
            for slide in lesson["slides"]:
                lines += slide_lines(slide)
            right = next(o for o in lesson["quiz"]["options"] if o.get("correct"))
            question = plain(lesson["quiz"]["q"], QUOTE)
            lines += ["", f"Question: {question} → {plain(right['text'], QUOTE)}"]
    tour = [lesson for lesson in course["lessons"] if lesson.get("hidden")]
    for lesson in tour:
        lines += [
            "",
            f"## {lesson['title']} ({lesson['minutes']} min)",
            "",
            plain(lesson["summary"]),
            "",
        ]
        for slide in lesson["slides"]:
            if "ref" in slide:
                other = slide["ref"].split("/")[0]
                lines.append(f"- Reuses `{slide['ref']}` from {number.get(other, other)}")
            else:
                lines += slide_lines(slide)
    return "\n".join(lines) + "\n"


def coverage(course: dict) -> str:
    titles = inventory_titles()
    number = numbered(course)
    by_item: dict[str, list[str]] = {}
    for lesson in course["lessons"]:
        if lesson.get("hidden"):
            continue
        for item in lesson.get("covers", []):
            parts = [f"{number[lesson['id']]} {lesson['title']}"]
            if lesson.get("video"):
                parts.append(f"video `{lesson['video']}`")
            by_item.setdefault(item, []).append(" · ".join(parts))
    lines = [
        "# Coverage",
        "",
        "Every item of `INVENTORY.md` and the lesson that teaches it. Generated by",
        "`scripts/build_docs.py`, which fails if an item is not covered.",
        "",
        "| Item | Inventory entry | Lesson and video |",
        "|------|-----------------|------------------|",
    ]
    for item in inventory_ids():
        lines.append(f"| {item} | {titles[item]} | {'; '.join(by_item.get(item, ['—']))} |")
    lessons = {lesson["id"]: lesson for lesson in course["lessons"]}
    lines += [
        "",
        "## The new tools",
        "",
        "Each new tool has a slide that says what it is for, screenshots with numbered spots, a",
        "video and a question in its module's quiz; most have a guided practice.",
        "",
        "| Tool | Lesson | What it is for | Screenshots | Video | Question | Practice |",
        "|------|--------|----------------|-------------|-------|----------|----------|",
    ]
    for item in course["whatsnew"]:
        lesson = lessons[item["lesson"]]
        idea = next(s["idea"] for s in lesson["slides"] if s.get("type") == "intro")
        shots = sum(1 for s in lesson["slides"] if s.get("type") in {"spotlight", "hotspots"})
        practice = f"`{lesson['sim']}`" if lesson.get("sim") else "—"
        video = f"`{lesson['video']}`" if lesson.get("video") else "—"
        lines.append(
            f"| {item['title']} | {number[lesson['id']]} {lesson['title']} | {plain(idea, QUOTE)} | "
            f"{shots} | {video} | {plain(lesson['quiz']['q'], QUOTE)} | {practice} |"
        )
    lines += [
        "",
        "Slide-level detail (which screenshot and region each step points at) is in",
        "`CURRICULUM.md`.",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    found = [f"[{lang}] {problem}" for lang in LANGS for problem in problems(lang)]
    found += equivalence()
    if "--no-media" not in argv:
        found += media_problems()
    for problem in found:
        print(problem, file=sys.stderr)
    if found:
        print(f"{len(found)} problems.", file=sys.stderr)
        return 1
    if "--check" not in argv:
        course, _, _ = load("en")
        (TUTORIAL / "CURRICULUM.md").write_text(curriculum(course), encoding="utf-8", newline="\n")
        (TUTORIAL / "COVERAGE.md").write_text(coverage(course), encoding="utf-8", newline="\n")
        print("CURRICULUM.md and COVERAGE.md written.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
