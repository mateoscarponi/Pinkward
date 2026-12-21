# Colours

Pinkward has one light look, called Ledger, shared by the application (`static/css/app.css`), the
tutorial (`tutorial/assets/css/tutorial.css`) and the project site (`site/src/styles/site.css`). It
is set like a paper ledger: cream paper, ink text, serif headings, thin rules and square corners.
Colour appears only where it means something, and it always means the same thing.

## Surfaces and text

| Token          | Value     | Use                                  |
| -------------- | --------- | ------------------------------------ |
| `--bg`         | `#f6f1e7` | the page                             |
| `--surface`    | `#fffdf8` | cards, tables, menus                 |
| `--surface-2`  | `#efe8da` | hover, selected rows, code           |
| `--field`      | `#ffffff` | inputs                               |
| `--line`       | `#e3dac8` | dividers inside cards                |
| `--line-2`     | `#d0c6b1` | card borders, the rule under the bar |
| `--line-3`     | `#9c8e74` | secondary buttons                    |
| `--field-line` | `#8d8068` | input borders (3:1 against the page) |
| `--text`       | `#211c18` | text, the page you are on in the menu |
| `--text-2`     | `#5a5048` | secondary text                       |
| `--text-3`     | `#6a5f54` | hints and labels                     |

## Action: burgundy

| Token            | Value     | Use                                                       |
| ---------------- | --------- | --------------------------------------------------------- |
| `--accent`       | `#7a1f2b` | buttons and links                                         |
| `--accent-hover` | `#5e1520` | hover                                                     |
| `--focus`        | `#93303d` | focus ring; the outline of tutorial spotlights and videos |
| `--accent-soft`  | `#f3dcdc` | counters and soft highlights                              |

There is one accent. `--ward-eye` (`#d6337f`) is the eye of the mark, and nothing else.

## Meaning: five tones

Every status in Pinkward uses one of five tones. Each tone has a dark text colour, a dot that
carries the hue, and a pale background. A badge always has a word as well, so the colour is never
the only signal.

| Tone  | Means              | Text      | Dot       | Background | Examples                                |
| ----- | ------------------ | --------- | --------- | ---------- | --------------------------------------- |
| red   | act now            | `#9b2226` | `#c2463f` | `#fbe1dd`  | Immediate, Fail, overdue                |
| amber | soon               | `#734600` | `#c8902a` | `#f8e6c4`  | Urgent, a warning, a deadline coming up |
| blue  | planned or running | `#1d4f7a` | `#4a7cab` | `#dfe9f3`  | Planned, Running, Information           |
| grey  | keep an eye on it  | `#5a5048` | `#a2978a` | `#ebe4d5`  | Monitor, Could not check, Closed        |
| green | done               | `#2c6a3a` | `#4f8a5b` | `#dcecd8`  | Pass, Verified fixed                    |

The tutorial's first module teaches this legend ("What each color means"), so the same colours mean
the same thing on every page a person sees. The areas of the application have no colour of their own:
the open group of the menu and the page title say where you are.

## Rules

- **Light only.** Every page declares `color-scheme: light`. Screenshots and videos in the tutorial
  are taken in the same light look. The one dark surface is the map on the site's first page: the
  part of your ground nobody has looked at yet.
- **Calm by default.** Large areas are paper; strong colour fills at most a badge, a note, an edge or
  a button.
- **Contrast.** Every text colour meets WCAG AA (4.5:1) on every surface, and each tone's text
  meets it on its own background. `tests/test_site.py`, `tests/test_project.py` and
  `tests/test_tutorial.py` check it.
- **Charts** use the dots, in the order red, amber, blue, grey, green.
