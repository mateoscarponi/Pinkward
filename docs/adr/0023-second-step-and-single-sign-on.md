# ADR 0023: A second step at sign-in, and single sign-on

- **Status:** accepted
- **Date:** 2026-12-20

## Context

What Pinkward knows about an organization is what an attacker would ask for first. Until now a
password alone opened it, and a second step was left to a reverse proxy that a small organization
does not have. The research is R31 in [research.md](../research.md).

## Decision

### One maintained library, few of its pages

The codes, passkeys and single sign-on come from `django-allauth`, which is free, instead of
cryptography of our own. Its release notes show steady security fixes in exactly these parts, so the
lowest version accepted holds every published one (65.23.2), and `pip-audit` watches it in CI. Only
the pages Pinkward uses have an address: no sign-up, no password reset by e-mail, no codes by e-mail
or text message. The sign-in page, its rate limit and its audit events stay Pinkward's own.

### The session opens after the last step

A right password opens no session when a second step exists; it only leads to the code page. Two
more things close the ways around it:

- The admin site's own sign-in form is gone: it sends people to the platform's page.
- A middleware ends any session of a person with a second step that never gave it, however it was
  opened. So setting one up also closes every older session.

### Codes

- Authenticator app: six digits, 30 seconds, one step of tolerance on each side, each code accepted
  once, the one that set the app up included.
- Ten recovery codes, each good once, shown once. New ones replace the old.
- Five wrong codes in fifteen minutes stop that person's code page, right codes included, until the
  wait is over. Only someone with the right password reaches that page.
- The app's key and the seed of the recovery codes are encrypted with a key derived from
  `DJANGO_SECRET_KEY`. After a key change they are encrypted again the next time each person uses
  their second step, as long as the old key is in `DJANGO_SECRET_KEY_FALLBACKS`. NIST asks for
  recovery codes to be stored hashed (R31.1); the library derives them from the seed, so they are
  encrypted instead. A copy of the database alone reveals neither.

### Passkeys

- A passkey is a second step after the password, never a way in alone. Whoever has one is offered it
  first, because it is the only step a fake page cannot steal (R31.1, R31.4).
- A small script of the platform's own passes the browser's answer to the form. It needs a browser
  from 2025 or later (R31.5); older ones see a sentence that says so, and codes still work.
- A passkey belongs to the host name of the page where it was made. If the platform's address
  changes, people sign in with a recovery code and add new ones.
- The first passkey also creates the ten recovery codes, as the first app does.

### Sensitive changes ask again

Setting up or removing a second step, making recovery codes and changing an organization's rule
need a confirmation from the last five minutes. Someone with a second step confirms with it, not
with the password, so a stolen password cannot remove it.

### An organization can ask for it

An administrator who has a second step can ask everyone for one, with 7, 14 or 30 days to get
ready. After that day, a member or consultant without one is sent to set it up instead of reaching
any page of that organization. Nobody is locked out and other organizations are not affected.

### Help from the operator

`manage.py reset_second_step <username>` removes a person's second step, ends their sessions and
writes it down. There is no other way back in: no security questions, no e-mail, no text message.

### Single sign-on

Off unless the operator sets the address and the credentials of an OpenID Connect provider they
already have, in the environment. A free one they host themselves works. One provider per platform.

- **It opens accounts, it never creates them.** A person is the issuer and its identifier (`sub`),
  which the standard says never changes hands (R31.6). An e-mail address can, so it is used once: a
  first sign-in links the only account with that address, and only if the provider says it verified
  it (the JSON value `true`). Someone whose provider does not say so signs in with their password
  and links it under *My sign-in*. An account already linked is never linked again by e-mail.
- **Never an operator's account.** Staff and superusers use their password and their second step.
  Otherwise whoever runs the provider would run this platform.
- **The second step stays.** What the provider asked is not known here, so it does not count as the
  second step, neither for a person nor for an organization that requires one.
- **Every call goes through the guard for outside connections**, through the method the library
  offers for it (`get_requests_session`): HTTPS only, no redirects, and only to the issuer's host
  and those in `OIDC_EXTRA_HOSTS`. Private addresses are refused unless the operator sets
  `OIDC_PRIVATE_NETWORK`; this computer and the addresses where cloud machines keep credentials are
  refused always.
- **The exchange** uses the code flow with PKCE and a one-time state tied to the browser. The ID
  token comes straight from the provider over verified TLS, which the standard accepts in place of
  its signature (R31.6); issuer, audience, expiry and person are checked. The library sends no
  `nonce`; PKCE and the state cover a stolen or swapped code.
- **Nothing is kept** but the link and when the person last signed in there: no tokens, no name, no
  picture.
- **Going to the provider** is a small page of ours that moves on by itself, so the content security
  policy still lets no form end on another site.
- Someone without a password confirms sensitive changes by signing in again at the provider, and it
  counts only if the provider says when it asked them (`auth_time`).

### Local mode

Nobody signs in in local mode, so nothing is asked, the pages do not exist and an organization's
rule has no effect.

## Consequences

- Someone who steals the password of a person without a second step can set up their own once the
  days are over. The administrators' page shows who still has only a password; the days to get ready
  exist to bring that number to zero.
- The codes already used and the counts of wrong ones live in the cache, like the sign-in limits.
  With more than one web process, `REDIS_URL` must be set, as `docker-compose.yml` does; otherwise
  each process keeps its own.
- While somebody sets up an app, its key waits unencrypted in their session, in the database, until
  they type the first code.
- Losing `DJANGO_SECRET_KEY` makes every app and recovery code useless. Nobody gets in with a wrong
  one; the operator puts the old key back or resets each person.
- Single sign-on needs a provider on port 443 with a certificate that browsers trust. Signing out
  here does not sign out there, and closing an account there does not close it here: the operator
  still does it, although nobody can sign in through a closed account at the provider.
- There is no rule for the whole platform yet, for example for operators only.
