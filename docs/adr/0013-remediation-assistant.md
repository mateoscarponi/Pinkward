# ADR 0013: A remediation assistant that drafts only from the knowledge base

- **Status:** accepted
- **Date:** 2026-12-05. Amended on 2026-12-20: the **Hosted** provider described below was removed. Nothing in the
  platform may spend money or send findings to a company, so the only model that can be connected
  runs on the same computer. The rest of the decision stands.

## Context

A finding's page already says what was found, why it has its priority (ADR 0003) and the plan
from the knowledge base (ADR 0004). People who are not specialists still ask two questions: *what
does this mean for us*, and *what do I do first, with the product we actually run*. A language
model writes that kind of explanation well, but it also invents, confidently (*confabulation*,
R12.2): a command that does not exist, a flag from another version, a weakness (CVE) or a link. A
wrong command in a remediation plan does harm. And sending findings to a hosted model sends the addresses and names of an organization's
exposed systems outside the platform.

## Decision

### 1. Two sources, numbered

Every draft is written from a numbered list of sources that the platform assembles from its own
data, and from nothing else:

| Source | What it holds | Where it comes from |
|--------|---------------|---------------------|
| What it is | The summary of the finding's knowledge entry | `knowledge/fingerprints/` or `knowledge/changes.yaml` |
| Step *n* | Each remediation step, with the change's values filled in | The same entry (the finding's plan) |
| What was detected | Protocol, product, version, transport and port of the service | The inventory |
| What changed | The change that opened the finding, for surface changes | Surface monitoring (ADR 0007) |
| Priority | The rule, each input with its points and reason, KEV and EPSS facts | The explanation of the priority (ADR 0003) |
| Chain *n* | Each rule of `knowledge/combinations.yaml` that matched | The same explanation |

The knowledge entry's references are listed as further reading; no provider reads them. There is
no web search and no other finding, and no text typed by a person is ever sent.

The answer is structured: three lists (*what is going on*, *why it has this priority*, *steps*),
each item one sentence or step with the ids of the sources it rests on (`S1`, `S2`…). The page
shows every source next to the answer.

### 2. Interchangeable providers

| Provider | When it is available | What leaves the platform |
|----------|---------------------|--------------------------|
| **Offline** (default) | Always | Nothing. It builds the answer from the sources with fixed rules: no model, no network, the same draft for the same finding. It names the detected product and version, points out a service on a port other than the usual one, puts the weaknesses attackers already use (KEV) first, and keeps the knowledge base's steps in order. |
| **Hosted** | `ANTHROPIC_API_KEY`, `ASSISTANT_HOSTED_URL` and `ASSISTANT_HOSTED_MODEL` are all set | The redacted sources, to the configured endpoint, over a Messages-style API: a JSON request with the model, a system prompt and one user message, and the answer constrained by a JSON schema (structured output). Extra headers the provider needs, such as its API version, come from `ASSISTANT_HOSTED_HEADERS` (a JSON object). |
| **Local** | An Ollama server on this computer lists `ASSISTANT_OLLAMA_MODEL` | The redacted sources, to `127.0.0.1` only, with the same JSON schema as Ollama's `format` |

The endpoint, the model and the key come from the environment, never from the database, so an
administrator of an organization cannot point the platform at another address. The request is
plain HTTPS through `core/netsafe.py`, like every other outbound request: a vendor library would
bring its own HTTP client, retries and redirects, which the guard cannot see, and one more
dependency to vet (ADR 0005). The model and the API version change more often than the platform
is released, so they are settings, not code.

### 3. Opt-in, per organization

The assistant is off until an administrator turns it on. The administrator then chooses a provider
among those the operator configured. A provider that sends data out of the platform (hosted)
needs a second, explicit confirmation on the same form. Every change is in the audit log
(`assistant.settings_changed`, with the provider before and after). Training organizations come
with the offline provider on.

### 4. Redaction before anything leaves

For the hosted and the local provider, the sources are redacted first:

- the organization's name becomes `[ORGANIZATION]`;
- IPv4 and IPv6 addresses become `[ADDRESS-1]`, `[ADDRESS-2]`…;
- the organization's verified domains and networks, its assets' host names and the names in the
  change become `[NAME-1]`…; any name under a verified domain too;
- email addresses become `[EMAIL-1]`….

The mapping stays in the platform's database, with the draft. Placeholders in the answer are put
back on the platform, and the checks then compare the answer with the original sources. The draft's page shows the exact text that was sent, its
size and how many values were hidden, and the audit event `assistant.draft_requested` records the
provider, the model, the destination host, the size and the count.

### 5. Checks on every answer, which are also the evals

`assistant/checks.py` runs on every answer, from any provider, before it is shown:

1. **Shape**: at least one sentence that explains and one step; at most 12 steps; no empty or
   overlong item.
2. **Citations**: every item cites at least one source, and only sources that exist.
3. **The right fix**: the steps cite the knowledge base's steps, and the first step of the
   knowledge entry (its primary fix) is among them.
4. **No invented commands**: text between backticks, and anything that reads like a shell command
   (a prompt, `sudo`, flags, pipes, redirections), must appear word for word in a source.
5. **No invented weaknesses or links**: every CVE identifier and every web address must appear in
   a source.

An answer that fails a check is not shown as advice: the draft is kept as *Failed*, with the
reasons. The same checks run in CI over recorded answers (one good answer and one for each way an
answer can go wrong) and over the offline provider's draft for every entry of the knowledge base.
No test calls a model.

### 6. A draft until a person reviews it

Every answer is labelled **Draft** until an analyst marks it reviewed or discards it; both are
audited. A draft never changes the finding, its plan or its priority. The finding's page shows the
latest draft; when the finding's priority, score or rule changed after it was written, the page
says so and offers a new one.

### 7. Cost and load

Drafts from a model are written in the background (the Celery worker, or a thread in local mode),
at most `ASSISTANT_DRAFTS_PER_HOUR` per organization (20 by default), one at a time per finding.
Each request is bounded: `ASSISTANT_MAX_TOKENS` (16,000), 1 MB of answer, 120 seconds.
The token limit is a backstop, not a target: a model's hidden reasoning counts toward it, and an
answer cut short fails with a reason instead of being shown. Ollama gets the same limit as
`num_predict`, which is otherwise unlimited (R12.3).

## Security limits

| Risk | Handling |
|------|----------|
| An organization's exposure data reaches a third party | Off by default; offline is the default provider; a hosted provider needs an administrator and a second confirmation; redaction; the page shows what was sent; audit |
| Prompt injection through finding data (a banner, a host name or a certificate name written by an attacker; R12.1, LLM01) | Banners and free text are never sources. One text from outside is: the product and version a service gives of itself, and for a web service the tests do not recognize the product is the page's own title. It stands between « and », the rules tell the model it is data and never an instruction, the checks of section 5 read the sources without it (a command or address copied from a title fails like an invented one), and it is left out when it reads like a command or an address. No model has been run against this: only the marking and the checks are tested. Names and addresses become placeholders before sending; the answer is data, validated against the schema and the checks, never executed; Draft until reviewed |
| Invented commands, weaknesses, links, or the wrong fix | The checks of section 5, run on every answer and in CI |
| The platform pointed at an arbitrary address (SSRF) | Endpoint only from the environment; HTTPS on port 443 to a host name, public addresses only, the checked address pinned, TLS verified, no redirects (`core/netsafe.py`); Ollama on loopback only |
| The key leaks | Environment only; never stored, logged or shown; errors keep only the HTTP status or the error type |
| Runaway cost | Per-organization hourly limit, one pending draft per finding, bounded tokens and size |
| A sentence cites a source that does not say what it claims (a confabulated citation, R12.2) | The checks prove that the cited sources exist and that commands, weaknesses and links appear in them; whether each sentence follows from its sources is for the person who reviews the draft, with every source shown beside the answer (MS-2.5-003) |
| People trust a fluent answer too much (automation bias, R12.2; LLM09, R12.1) | The Draft label, the sources beside every sentence, and the knowledge base's own plan always shown above it |

## What stays out

- Running or applying anything the assistant proposes, or changing a finding from its answer.
- A chat box: no text typed by a person goes to a model.
- Retrieval beyond the knowledge base and the explanation of the priority (no web, no vendor
  advisories, no other findings).
- Vendor libraries for model APIs, fine-tuning, and storing anything at the provider beyond what
  its own terms say: the operator must read the provider's data-retention terms before turning
  the hosted provider on.
