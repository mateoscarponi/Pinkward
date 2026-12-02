# Research: how the best products teach themselves

What the tutorial takes from first-rate onboarding and from instructional design, and why. Patterns
only: no design or text is copied.

## Product onboarding

| Reference | What it does well | What the tutorial takes |
|-----------|-------------------|-------------------------|
| Stripe (sandboxes, test mode) | Every feature can be tried in an isolated environment with fake data; nothing real moves | The whole course runs on the Saltmarsh Logistics training organization: documentation addresses and recorded answers. Every "Try it in Breakwater" button opens that organization |
| Linear | Teaches inside the product with sample work items that each explain one feature; keyboard-first | Each module ends with a concrete task in the real app ("open the VPN finding and read why it is Immediate") instead of a generic "explore" |
| Notion (getting-started page) | A checklist of small tasks with a short explanation and a moving picture each; progress is visible | A persistent checklist per module, badges, and "continue where you left off" |
| Figma (learning courses) | Short videos with chapters, then a practice file | A 30–90 s video per module, with chapters, captions and a transcript, followed by a guided simulation |
| Vercel (getting started) | Numbered steps, one action per step, a clear "next" | One idea per slide, numbered steps, a single primary button |
| Datadog (learning center) | Learning paths by role, hands-on labs, short quizzes and certificates | Role paths (owner or manager, IT, CERT or provider), guided labs, a 2–3 question quiz per module and badges |

## Product-tour libraries

| Library | Pattern | Decision |
|---------|---------|----------|
| Driver.js (MIT) | Dimmed overlay with a rounded cut-out around one element, padding around it, an anchored popover with title, text, "Previous / Next" and progress ("2 of 5"); Esc closes; arrow keys move | Same anatomy for the spotlights on real screenshots |
| Shepherd.js (MIT) | Steps that advance only when the user performs an action ("advance on"); focus kept inside the step; Esc exits | The guided simulations validate each step before moving on |
| Intro.js (AGPL) | Hints: pulsing dots that open a tooltip when tapped | Hotspots on screenshots. The library itself is not used: its licence is not compatible with this project's |

The tutorial uses no third-party JavaScript. Its spotlights point at screenshots, not at a live
page, so a small module of its own is enough, keeps the strict Content-Security-Policy of the
landing page and works offline.

## Instructional design

| Principle | How it shows up |
|-----------|-----------------|
| Microlearning | Modules of 3–8 slides, one idea per slide, about 5 minutes each; a 5-minute quick tour |
| Cognitive load: segmenting | Each screen is explained one region at a time (numbered coach marks), never all at once |
| Signalling | The spotlight dims everything except what the text talks about |
| Coherence | No decoration that does not teach; motion only to show where to look or what changed |
| Pre-training | Key terms are defined before they are needed, with a hover glossary and an analogy the first time |
| Show, then do ("I do, we do, you do") | Video or spotlight (show) → guided simulation with feedback (we do) → "Try it in Breakwater" with a task (you do) |
| Worked examples | Real findings of the training company are read line by line before the learner reads one alone |
| Retrieval practice | 2–3 questions at the end of each module, with an explanation for every answer, right or wrong |
| Spacing and review | A printable cheat sheet and the map of the journey to come back to |
| Learner control | Keyboard, swipe, chapters, playback speed, search, resume; nothing forces a pace |
| Plain language | Short sentences, active voice, second person; every acronym expanded on first use |

## Accessibility references

WCAG 2.2 AA: keyboard operation, visible focus, contrast AA, captions for every video, text
alternatives for every image, `prefers-reduced-motion`, and no content that relies on hover alone
(every hover also works with focus and tap).
