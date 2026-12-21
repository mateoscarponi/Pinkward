# Learn Pinkward: the tutorial

A hands-on course on every screen of Pinkward for people who have never used it and do not work in
security. It runs on its own, offline, with the practice company Saltmarsh Logistics: 39 short
lessons in seven groups that follow the app's menu, each with slides that spotlight real
screenshots, a "Try it in Pinkward" button and a short check. The main screens also have a captioned
video, and a guided simulation where one fits. It also has a five-minute tour, learning paths, a glossary, search, a printable summary,
progress that survives a reload, and English and Spanish.

## Open it

```bash
python tutorial/serve.py           # http://127.0.0.1:8768/
```

Run Pinkward next to it (`python manage.py runlocal`, http://localhost:8765/). In local mode every
page of the app has a **Tutorial** button in its header that opens the lesson for that screen
(`core/tutorial.py`), and the first pages show a card that starts the five-minute tour. Elsewhere,
set `TUTORIAL_URL` to wherever the tutorial is served. The "Try it in Pinkward" buttons open the
same screen in your own copy.

## What is inside

| Route | View |
|-------|------|
| `#/` | Start: what is new, the learning paths, "continue where you left off" and progress |
| `#/tour` | The five-minute tour |
| `#/course` | Every lesson, in the seven groups and colours of the app's menu |
| `#/g/<group>` | One group, and its module check |
| `#/l/<lesson>/<slide>` | A lesson: slides, video, simulation, "Try it in Pinkward", check |
| `#/q/<group>` | The module check of a group |
| `#/glossary` | Every term, searchable; terms in the lessons open a short definition |
| `#/print` | A printable summary of every lesson |
| `#/next` | What to do next with your own organization |

## Files

| Path | Contents |
|------|----------|
| `index.html`, `assets/` | The page, its styles, scripts and fonts (no third-party code) |
| `content/en/`, `content/es/` | Course, glossary and simulations as JSON: edit text here (the interface's own words are in `assets/js/ui.js`) |
| `content/captions/` | Captions, chapters and transcripts of every video, in both languages |
| `media/captures/` | Screenshots and the regions the spotlights use (`manifest.json`) |
| `media/video/` | Videos (WebM) and their posters |
| `scripts/` | Preview server, capture and recording scripts, documentation builder |
| `INVENTORY.md`, `RESEARCH.md`, `CURRICULUM.md`, `DESIGN.md`, `COVERAGE.md` | Planning and coverage |

## Make the screenshots and videos again

Everything on screen comes from the real app, so it can be regenerated whenever the app changes.

```bash
python -m venv .venv-tutorial
.venv-tutorial/Scripts/pip install --require-hashes -r tutorial/scripts/requirements.txt   # Windows
python -m playwright install chromium ffmpeg        # or use an installed Chrome, see below

python tutorial/scripts/preview_server.py --any-hour   # a throwaway Pinkward on port 8767
.venv-tutorial/Scripts/python tutorial/scripts/capture/capture.py
.venv-tutorial/Scripts/python tutorial/scripts/record/record_all.py            # or name a few videos
python tutorial/scripts/build_docs.py               # check content, write CURRICULUM and COVERAGE
```

The recorder needs Playwright's ffmpeg (`python -m playwright install ffmpeg`) to encode the videos.
Set `PLAYWRIGHT_CHANNEL=chrome` (or `msedge`) to record with an installed browser instead of
Playwright's Chromium. Screenshots and videos use the app's light theme at 1920×1080. The preview
server starts from a new database every time, or from a copy of yours with `--from-db`, and never
touches the original: restart it between the screenshots and the videos, so each run finds the
state it expects. Its Pinkward (`scripts/preview_app.py`) is offline: it only talks to this computer,
and it marks the public lists as read so the screens show no download warnings. Tests and retests
need the training testing window, 08:00–18:00 UTC. With `--any-hour`, when that window is closed, the
rules of the practice organizations are signed again with one that is open now, so the hours you see
in a screenshot depend on when it was taken.

The scripts only use the practice organizations, whose discovery, checks, contact lookups, cloud
account, assistant and integrations answer from recordings or documentation addresses. They never
press anything that would reach a real domain or address, and a warning they send goes to a
reserved example address printed on the preview server's console.

Each video weighs 1–4 MB; they are kept in the repository with their posters, captions and
transcripts. A video that has not been recorded yet shows its poster and how to record it.
