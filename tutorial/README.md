# Learn Breakwater: the first-run tutorial

A hands-on tour of every screen of Breakwater for people who have never used it and do not work in
security. It runs on its own, offline, with the training company Saltmarsh Logistics: slides with
spotlights on real screenshots, short captioned videos, guided simulations, quizzes, a glossary, a
journey map, search, a printable cheat sheet, badges and "continue where you left off", in English
and Spanish.

## Open it

```bash
python tutorial/serve.py           # http://127.0.0.1:8768/
```

Run Breakwater next to it (`python manage.py runlocal`, http://localhost:8765/) so the "Try it in
Breakwater" buttons open your own copy. In local mode the application's header shows a **Learn**
link to the tutorial; elsewhere set `TUTORIAL_URL`.

## Files

| Path | Contents |
|------|----------|
| `index.html`, `assets/` | The page, its styles, scripts and fonts (no third-party code) |
| `content/en/`, `content/es/` | Course, glossary and simulations as JSON: edit text here |
| `content/captions/` | Captions, chapters and transcripts of every video |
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

python tutorial/scripts/preview_server.py           # a throwaway Breakwater on port 8767
.venv-tutorial/Scripts/python tutorial/scripts/capture/capture.py
.venv-tutorial/Scripts/python tutorial/scripts/record/record_all.py
python tutorial/scripts/build_docs.py               # check content, write CURRICULUM and COVERAGE
```

Set `PLAYWRIGHT_CHANNEL=chrome` (or `msedge`) to record with an installed browser instead of
Playwright's Chromium. Screenshots and videos use the app's light theme. The preview server starts
from a new database every time: restart it between the screenshots and the videos, so each run
finds the state it expects. Screenshots and videos that start a test or a retest need the training
testing window, 08:00–18:00 UTC. The scripts
only use the training organization and never press anything that would contact a real domain.

Each video weighs 2–5 MB (about 50 MB in all); they are kept in the repository with their
posters, captions and transcripts. A video that has not been recorded yet shows its poster and how to record it.
