# Design of the tutorial

## Audience and promise

Someone who has never used Breakwater and does not work in security: a small-business owner, a
manager, an IT generalist. At the end they know what every function is for, when to use it and what
to do with what it shows. The promise on the first screen: "Learn to see what attackers see, fix it
and prove it", with nothing real touched.

## Identity

The tutorial is part of the product, not a separate site:

- the application's tokens (`static/css/app.css`): dark surfaces, one teal accent (`#3fe0c5`),
  amber for warnings, the same light palette when the system asks for light;
- Inter and IBM Plex Mono, self-hosted, copied from the landing page with their licences;
- the Breakwater mark (the wave and the wall) and the product's own words for every button;
- the real product on screen: every screenshot and video comes from the current app.

## Structure

| View | Route | Purpose |
|------|-------|---------|
| Start | `#/` | Hero with the real overview and a slow spotlight tour, learning paths, all modules, badges, progress ring, "continue where you left off" |
| Journey map | `#/map` | The eight stages of the product's flow (get to know it → prove it's yours → see → understand → fix → prove it's fixed → show → keep it that way); every node opens its module |
| Module player | `#/m/<module>/<slide>` | Slides, a video, a guided simulation and a quiz; progress bar; "Try it in Breakwater" |
| Glossary | `#/glossary` | Every term, filterable; each term links back to the slides |
| Cheat sheet | `#/cheatsheet` | One printable page: per module, the key points and the task to try |
| Next steps | `#/next` | From training data to your own organization |

## Educational tools

| Tool | How it works | Why |
|------|--------------|-----|
| Slides | One idea each, keyboard (← →), swipe, buttons and a progress bar; every slide states its goal, an everyday analogy, what to do, what you will see and the typical mistake | Microlearning; segmenting |
| Videos | 30–90 s per module, recorded from the real app at 1920×1080 with a visible cursor and highlights; WebVTT captions on by default (English and Spanish), chapters, speed control, a live transcript and a downloadable one | Show before do; captions for everyone |
| Spotlight and coach marks | A real screenshot with everything dimmed but one region, an animated outline, a numbered marker and an animated arrow; numbered steps beside it explain each part; ← → move through the steps | Signalling; one region at a time |
| Hotspots | Pulsing dots on a screenshot; tapping one explains what that control does and what happens next | Exploration without risk |
| Alternatives | Cards that compare the options of one decision: strengths, risks, when to choose it (proof methods, levels 0–3, fix or accept, drill modes, priorities) | Decisions, not features |
| Guided simulations | Faithful copies of five key flows (verify a domain, read why a finding is critical, accept a risk with two people, retest, check the evidence pack); each step is checked before the next opens, with hints | "We do" before "you do" |
| Try it in Breakwater | Every module opens the matching screen of your own copy with a concrete task | Transfer to the real tool |
| Progress and badges | Saved in `localStorage`: slides seen, quiz scores, finished modules, last position | Motivation; resume later |
| Pop-up glossary | Underlined terms show their definition and analogy on hover, focus or tap | Pre-training without interruptions |
| Search | "How do I accept a risk?" searches modules, slides and the glossary, in the current language | Learner control |
| Quizzes | Two or three questions per module; every answer, right or wrong, explains itself | Retrieval practice |

## Interaction and motion

Motion only shows where to look or what changed: the spotlight glides from region to region
(520 ms), its outline pulses once, the arrow draws itself towards the region, slides rise in.
`prefers-reduced-motion` turns every animation off and shows final states.

## Accessibility

- Every control is a native button or link; focus is always visible; the player and the
  screenshots answer to the keyboard (a simulation's screenshot accepts Enter as the accessible
  answer).
- Text contrast meets WCAG AA in both colour schemes; information never depends on colour alone.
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
   `scripts/record/`) against a throwaway Breakwater (`scripts/preview_server.py`), so they can be
   made again whenever the app changes. Captions are written by hand in each script and timed by the
   recording itself.
5. **Light media, committed.** A video of mostly still screens weighs about 200 KB in WebM (VP8),
   so videos, posters, captions and screenshots are all in the repository and the tutorial works
   from a fresh clone. If a video is missing, the player shows its poster and how to record it.
6. **No narration.** Captions are on by default instead; a voice would need extra software and would
   go out of date with every change.
7. **Only safe actions on camera.** Recordings use the training organization, documentation
   addresses and recorded answers; they never trigger an action that would contact a real domain
   (a contact lookup for a notice, a proof check, a test of a domain scope).
8. **English first, Spanish included.** The interface and all content exist in both languages; the
   language button switches without reloading, and the structure accepts more languages.
