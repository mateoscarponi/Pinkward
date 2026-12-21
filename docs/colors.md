# Colours

Pinkward has one light look, shared by the application (`static/css/app.css`), the tutorial
(`tutorial/assets/css/tutorial.css`) and the landing page (`site/css/site.css`). Most of the screen
is warm paper and dark graphite text. Colour appears only where it means something, and it always
means the same thing.

The values come from ten 50–900 palettes (Paper, Stone, Slate, Graphite, Indigo, Sky, Coral,
Amber, Sage and Crimson). Pinkward uses Paper and Graphite for surfaces, Graphite and Slate for
text, Sky for action, and Crimson, Amber, Sky, Slate and Sage for meaning. Stone, Indigo and Coral
are left out: next to the paper they would add a second accent or a louder red.

## Surfaces and text

| Token          | Value     | Step                    | Use                                     |
| -------------- | --------- | ----------------------- | --------------------------------------- |
| `--bg`         | `#f3f1ec` | Paper 50                | the page                                |
| `--surface`    | `#f8f7f4` | Graphite 50             | cards, tables, menus                    |
| `--surface-2`  | `#edebe6` | Paper 100               | hover, selected rows, code              |
| `--field`      | `#ffffff` |                         | inputs                                  |
| `--line`       | `#e3e1dc` | between Paper 100–200   | dividers inside cards                   |
| `--line-2`     | `#d9d7d2` | Paper 200               | card borders                            |
| `--line-3`     | `#a3a19d` | Paper 400               | secondary buttons                       |
| `--field-line` | `#888681` | Paper 500               | input borders (3:1 against the page)    |
| `--text`       | `#1f1e1c` | Graphite 900            | text                                    |
| `--text-2`     | `#4f5359` | Slate 700               | secondary text                          |
| `--text-3`     | `#656970` | between Slate 600–700   | hints and labels                        |

## Action: harbour blue

| Token            | Value     | Step     | Use                                                     |
| ---------------- | --------- | -------- | ------------------------------------------------------- |
| `--accent`       | `#1e5780` | Sky 700  | buttons, links, where you are                           |
| `--accent-hover` | `#0a3e60` | Sky 800  | hover                                                   |
| `--focus`        | `#3071a1` | Sky 600  | focus ring; the outline of tutorial spotlights and videos |
| `--accent-soft`  | `#dbeefe` | Sky 100  | focus halo, counters                                    |

There is one accent. Nothing else on a page is blue unless it is clickable, selected, or a
"planned or running" status.

## Meaning: five tones

Every status in Pinkward uses one of five tones. Each tone has a dark text colour, a dot that
carries the hue, and a pale background. A badge always has a word as well, so the colour is never
the only signal.

| Tone  | Means              | Text      | Dot       | Background | Examples                                        |
| ----- | ------------------ | --------- | --------- | ---------- | ----------------------------------------------- |
| red   | act now            | `#912727` | `#d95450` | `#ffe4e1`  | Immediate, Fail, overdue                        |
| amber | soon               | `#6f4a03` | `#e0a23a` | `#ffe7c7`  | Urgent, a warning, a deadline coming up         |
| blue  | planned or running | `#1e5780` | `#4c93c9` | `#dbeefe`  | Planned, Running, Information                   |
| grey  | keep an eye on it  | `#4f5359` | `#9da2a9` | `#e7ebf3`  | Monitor, Could not check, Closed                |
| green | done               | `#445941` | `#6e8a6a` | `#def2db`  | Pass, Verified fixed                            |

The tutorial's first module teaches this legend ("What the colors mean"), so the same colours mean
the same thing on every page a person sees.

## Areas of the app

Each sidebar group borrows one tone so people can tell where they are at a glance: blue for
"What is exposed", grey for "Your name and keys", amber for "Safety checks", red for "Fix it" and green for "Prove it". The tone
colours the group heading, the current page, the top edge of summary tiles and the marker beside
section titles. A thin band of the four dots runs under the top bar, and page titles sit on a pale
Sky band.

## Rules

- **Light only.** Every page declares `color-scheme: light`. Screenshots and videos in the tutorial
  are taken in the same light theme.
- **Calm by default.** Large areas are paper or a pale wash of a tone; strong colour fills at most a
  badge, a note, an edge or a bar.
- **Contrast.** Every text colour meets WCAG AA (4.5:1) on every surface, and each tone's text
  meets it on its own background. `tests/test_site.py` checks the landing page's tokens.
- **Charts** use the dots, in the order red, amber, blue, grey, green.
