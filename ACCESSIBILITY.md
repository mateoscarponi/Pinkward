# Accessibility

Pinkward is meant to be used by the people who own the problem, not only by security specialists:
an office manager, an IT generalist, a clinic administrator. So everything it shows has to work
with a keyboard, a screen reader, zoom and reduced motion.

## Our target

**WCAG 2.1 level AA** for the three things this repository ships:

| Part | Where |
|------|-------|
| The web application | `templates/`, `static/` |
| The first-run tutorial | `tutorial/` |
| The landing page | `site/` |

## What we do

- **Plain language.** Every acronym is explained where it appears; findings say what happened and
  the first fix in everyday words.
- **Keyboard first.** Every control is reachable and usable with the keyboard, in a logical order,
  with a visible focus ring. Pages start with a *Skip to content* link.
- **Structure for assistive technology.** Real headings, landmarks, labelled controls and tables
  with headers; status changes (a retest result, a copied command) are announced in live regions.
- **Colour is never the only signal.** Priorities and results carry a word as well as a colour,
  and text meets AA contrast (4.5:1, or 3:1 for large text and interface parts).
- **Motion you can stop.** Animations run once, end in the state the page already shows, and are
  switched off by the system's *reduce motion* setting or the page's *Pause motion* switch.
- **Zoom and small screens.** Layouts are built to reflow down to 320 CSS pixels without
  horizontal scrolling and to stay usable with text enlarged to 200%.
- **Media with text.** Tutorial videos have captions in English and Spanish, chapters and
  transcripts; images have text alternatives.
- **No third-party widgets.** There are no overlays or scripts from outside; accessibility is
  built into the code.

## How we check

- Automated checks in the test suite: text colours of the landing page are measured against AA
  contrast, every acronym on it must be explained, every anchor and `aria-controls` /
  `aria-labelledby` reference must resolve, and every recorded tutorial video must have captions.
- Manual passes with the keyboard only, across widths from 320 to 1920 pixels and with reduced
  motion, whenever the landing page or the tutorial changes.

## Known limitations

- A full pass with a screen reader (NVDA, VoiceOver) has not been recorded yet.
- The attack path map is a visual graph. It works from the keyboard and without JavaScript, but
  a screen-reader walk-through of it has not been tested yet.
- Recorded tutorial videos show the application as it was when they were recorded.

## Report a barrier

If something in Pinkward is hard or impossible to use for you, please open an issue with the
label `accessibility`, describing the page, what you tried and the assistive technology you use.
Barriers that stop someone from completing a task are treated as bugs, not as feature requests.
