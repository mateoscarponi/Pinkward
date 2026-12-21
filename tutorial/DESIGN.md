# Design of the tutorial

## Audience and promise

Someone who has never used Pinkward and does not work in security: a small-business owner, a
manager, an IT generalist. At the end they know what every function is for, when to use it and what
to do with what it shows. The promise on the first screen: "Learn to see what attackers see, fix it
and prove it", with nothing real touched.

## Identity

The tutorial is part of the product, not a separate site:

- the application's colours (`../docs/colors.md`): warm paper surfaces, graphite text, one
  harbour-blue accent for what you can click, and five tones that always mean the same thing
  (red act now, amber soon, blue planned or running, grey keep an eye on it, green done);
- Inter and IBM Plex Mono, self-hosted, copied from the landing page with their licences;
- the Pinkward mark (a sealed ribbon with a check) and the product's own words for every button;
- the real product on screen: every screenshot and video comes from the current app.

## Structure

| View | Route | Purpose |
|------|-------|---------|
| Start | `#/` | Hero with the real overview and a slow spotlight tour, three learning paths, all modules (a check mark once finished), a progress ring, "continue where you left off" |
| Journey map | `#/map` | The eight stages of the product's flow (get to know it → prove it's yours → see → understand → fix → prove it's fixed → show → keep it that way); every node opens its module |
| Module player | `#/m/<module>/<slide>` | Slides, a video, a guided simulation, "Your turn" (a task in your own copy) and a quiz; progress bar |
| Glossary | `#/glossary` | Every term, filterable; each term links back to the slides |
| Cheat sheet | `#/cheatsheet` | One printable page: per module, the key points and the task to try |
| Next steps | `#/next` | From training data to your own organization |

## Educational tools

| Tool | How it works | Why |
|------|--------------|-----|
| Slides | One idea each, in plain words for people who do not work in security: a title, one or two short sentences, at most one tip or warning, and the app's own labels; keyboard (← →), swipe, buttons and a progress bar | Microlearning; segmenting; less to read |
| Videos | 30–90 s per module, recorded from the real app at 1920×1080 with a visible cursor and highlights; WebVTT captions on by default (English and Spanish), chapters, speed control, a live transcript and a downloadable one | Show before do; captions for everyone |
| Spotlight and coach marks | A real screenshot with everything dimmed but one region, an animated outline, a numbered marker and an animated arrow; up to four numbered steps beside it, and only the current one is explained; ← → move through the steps | Signalling; one region at a time |
| Hotspots | Pulsing dots on a screenshot; tapping one explains what that control does and what happens next | Exploration without risk |
| Alternatives | Two to four cards that compare the options of one decision and say when each fits; the usual choice is marked (roles, proof methods, where names come from, fix or accept, levels 0–3, drill modes) | Decisions, not features |
| Guided simulations | Faithful copies of five key flows (verify a domain, read why a finding is critical, accept a risk with two people, retest, check the evidence pack); each step is checked before the next opens, with hints | "We do" before "you do" |
| Your turn | Before the quiz, every module gives one concrete task and a button that opens the matching screen of your own copy | Transfer to the real tool |
| Colour legend | The first module explains the five colours; slides use the app's own badges, so a colour means the same thing in both | Signalling; consistency |
| Progress | Saved in `localStorage`: slides seen, quiz scores, finished modules, last position | Motivation; resume later |
| Pop-up glossary | Underlined terms show a one-sentence definition on hover, focus or tap | Pre-training without interruptions |
| Search | "How do I accept a risk?" searches modules, slides and the glossary, in the current language | Learner control |
| Quizzes | Two questions per module, three answers each; every answer, right or wrong, explains itself | Retrieval practice |

## Interaction and motion

Motion only shows where to look or what changed: the spotlight glides from region to region
(520 ms), its outline pulses once, the arrow draws itself towards the region, slides rise in.
`prefers-reduced-motion` turns every animation off and shows final states.

## Accessibility

- Every control is a native button or link; focus is always visible; the player and the
  screenshots answer to the keyboard (a simulation's screenshot accepts Enter as the accessible
  answer).
- Text contrast meets WCAG AA on every surface of the single light colour scheme; information never
  depends on colour alone (every badge has a word).
- Every screenshot has a text alternative, and the steps beside it say in words what the
  spotlight shows; every video has captions and a transcript.
- A polite live region announces slide and step changes.
- Responsive from 360 px phones to wide screens: the steps move below the screenshot on narrow
  screens.

## Content model

Text is data, separate from code, so editing a sentence never touches logic:

- `content/<lang>/course.json`: stages, paths, modules, slides and quizzes;
- `content/<lang>/glossary.json` and `content/<lang>/sims.json`;
- `content/captions/<video>.<lang>.vtt`, `.chapters.<lang>.vtt` and `.txt`, written by the
  recording scripts from the captions in each script;
- `media/captures/manifest.json`: the regions of each screenshot, measured by the capture script.

`scripts/build_docs.py` checks that every region, term and simulation exists and that every item of
`INVENTORY.md` is taught, and writes `CURRICULUM.md` and `COVERAGE.md`. The test suite runs the same
check.

## Decisions

1. **No framework, no build, no third-party code.** Plain HTML, CSS and ES modules. The spotlights
   point at screenshots, not at a live page, so a small module is enough; product-tour libraries
   were studied for their patterns only (one of them is AGPL, which this project cannot use).
2. **Strict Content-Security-Policy and offline.** `default-src 'none'`, scripts, styles, fonts,
   images and media from the same origin only. Nothing is loaded from the internet.
3. **Its own server.** `serve.py` (standard library) adds what `http.server` lacks: `text/vtt` for
   captions, byte ranges so videos can jump to a chapter, security headers, and no directory
   listings or working files.
4. **Reproducible media.** Screenshots and videos are made by scripts (`scripts/capture/`,
   `scripts/record/`) against a throwaway Pinkward (`scripts/preview_server.py`), so they can be
   made again whenever the app changes. Captions are written by hand in each script and timed by the
   recording itself.
5. **Media committed.** A one-minute WebM (VP8) video of the app weighs 2–5 MB,
   so videos, posters, captions and screenshots are all in the repository and the tutorial works
   from a fresh clone. If a video is missing, the player shows its poster and how to record it.
6. **No narration.** Captions are on by default instead; a voice would need extra software and would
   go out of date with every change.
7. **Only safe actions on camera.** Recordings use the training organization, documentation
   addresses and recorded answers; they never trigger an action that would contact a real domain
   (a contact lookup for a notice, a proof check, a test of a domain scope).
8. **English first, Spanish included.** The interface and all content exist in both languages; the
   language button switches without reloading, and the structure accepts more languages.
