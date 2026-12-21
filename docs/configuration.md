# Optional features and their settings

Everything here is optional: Pinkward works without any of it. Each feature reads its
secrets from the server's environment (`.env`), never from the database, and needs a restart
after you set them. Back to the [README](../README.md#quick-start).

- [Links to the project](#links-to-the-project)
- [Second step at sign-in](#second-step-at-sign-in)
- [The platform's signing key](#the-platforms-signing-key)
- [Single sign-on](#single-sign-on)
- [Mail in your name: DMARC reports from a mailbox](#dmarc-reports-from-a-mailbox)
- [Remediation assistant](#remediation-assistant)
- [Cloud connector (AWS)](#cloud-connector-aws)
- [Ticket and chat integrations](#ticket-and-chat-integrations)

No search-engine key is needed: *Find my networks* and the check of a whole network find the
services nobody listed, from Pinkward itself.

## Links to the project

`SITE_URL` and `REPOSITORY_URL` add *About the project* to the top bar and links to the code to the
foot of every page. Leave them empty and the links are not shown. In local mode they need nothing:
the repository is the one your copy was cloned from, and the site is the one in `site/dist`, if you
built it. If you changed Pinkward for your organization, put the address of your own version in
`REPOSITORY_URL`.

## Second step at sign-in

Nothing to set: each person turns it on under *My sign-in*, and an organization's administrator can
ask everyone for it under *Signing in*. Three things to know:

- The secrets are encrypted with `DJANGO_SECRET_KEY`. If you change it, put the old one in
  `DJANGO_SECRET_KEY_FALLBACKS` until everyone has signed in once with their second step.
- A passkey works only at the address where it was added, over HTTPS (or on `localhost`). If you
  move the platform to another host name, people sign in with a recovery code and add a new one.
- With more than one web process, set `REDIS_URL` (the Docker setup does), so that a used code is
  refused by all of them.

If someone loses their phone and their recovery codes, make sure it is really them, then run
`python manage.py reset_second_step <username>`.

## The platform's signing key

Nothing to set: the platform makes its key with the first signature. It signs the rules of
engagement and the receipts of fixes. Anyone finds the public part at
`https://<your platform>/receipts/keys`.

- The private part is encrypted with `DJANGO_SECRET_KEY`. If you change that secret, put the old one
  in `DJANGO_SECRET_KEY_FALLBACKS`, run `python manage.py signing_key`, and then you can take it out.
  Without the old secret nothing signed before is accepted: tests stop until an administrator signs
  each set of rules again, and old receipts no longer pass on your platform.
- To change the key, run `python manage.py signing_key --new`. What the old one signed stays good.
- If someone else may have the key or the secret, change the secret and run
  `python manage.py signing_key --leaked`. Nothing the old key signed is accepted after that.

To check a receipt: `python manage.py verify_receipt receipt.json`.

## Single sign-on

Off by default. It works with any OpenID Connect provider you already have, including a free one you
host yourself.

1. At the provider, register an application (type *web*, *confidential*) with this return address:
   `https://<your platform>/accounts/single-sign-on/callback/`.
2. Set `OIDC_ISSUER` (the provider's address, starting with `https://`), `OIDC_CLIENT_ID` and
   `OIDC_CLIENT_SECRET`, and restart. `OIDC_NAME` changes the words on the button.

| Setting | When you need it |
|---------|------------------|
| `OIDC_EXTRA_HOSTS` | The provider answers from other host names too. Separate them with commas. |
| `OIDC_PRIVATE_NETWORK=true` | The provider is yours and lives on a private network (10.x, 172.16.x to 172.31.x, 192.168.x). An address on this same computer (127.0.0.1) is always refused. |

- It opens accounts that already exist and creates none. The first time, it finds the account by its
  e-mail address, if the provider says it verified the address and only one account has it. Otherwise
  the person signs in with their password and links it under *My sign-in*. So use it only with a
  provider whose verified addresses you trust.
- Operators (staff accounts) keep signing in with their password.
- A second step set up here is still asked for.
- The provider must answer on port 443 with a certificate that browsers trust.
- For accounts without a password, the provider must send `auth_time` when asked with `max_age`, or
  they cannot confirm a change to their sign-in.

## DMARC reports from a mailbox

DMARC reports can be uploaded on the *Mail in your name* page. To have Pinkward read them from
the mailbox your DMARC record sends them to, set the mailbox in the environment; it connects with
implicit TLS on port 993, marks what it read and never deletes anything.

```bash
DMARC_IMAP_HOST=imap.your-provider.example
DMARC_IMAP_USER=dmarc-reports@your-domain.example
DMARC_IMAP_PASSWORD=change-me
```

## Alerts about newly exploited flaws

Every two hours Pinkward asks CISA whether its catalogue of exploited flaws changed (one small
request, about nothing you run). When a new entry is about something in your inventory, the home
page says so and the organization's administrators get an e-mail. `KEV_ALERT_EMAILS=false` turns the
e-mails off; the notice on the home page stays.

Once a day it also reads the list that ENISA, the EU's cybersecurity agency, keeps of flaws attackers
use. Both lists are free and need no key, and each is fetched whole, so neither agency learns what
you run. `EU_KEV_URL=` (empty) turns the second one off.

The dates until which makers fix each version come from endoflife.date, free and without a key: the
whole catalogue once a day, only if it changed. `SUPPORT_DATES_URL=` (empty) leaves only the copy
that ships with Pinkward.

## Package names

*Package names* compares the dependency files people upload with the whole list of names of PyPI and
npm. The lists are fetched once somebody uploads a file for that registry, and then once a day:
about 11 MB for PyPI and 30 MB for npm, kept as about 30 MB in the database. All are free and need no
key, and no registry is asked about one name, so none learns what you use.

| Setting | What it is | Empty |
|---------|------------|-------|
| `BREACH_LIST_URL` | Every breach in the public list of Have I Been Pwned | Leaks cannot be written down by name |
| `PYPI_NAMES_URL`, `NPM_NAMES_URL` | Every name in the registry | Whether a name exists is *not known* |
| `PYPI_POPULAR_URL`, `NPM_POPULAR_URL` | The most downloaded packages | Mistyped names are not looked for |

## Programs that read your data

An administrator of an organization makes a pass on its page *Passes for programs*. Nothing to set, but the
operator of the platform can change two things.

| Setting | What it does | Default |
|---------|--------------|---------|
| `API_ENABLED` | `false` turns the API off for everybody: no pass works | `true` |
| `API_REQUESTS_PER_MINUTE` | Requests a minute for each pass | `60` |

With more than one web process, set `REDIS_URL` so that they share the count.

A proxy or a log in front of the platform must not keep the `Authorization` header: it has the pass.

## Proving that a domain is yours

`OWNERSHIP_RESOLVERS` lists the public DNS servers asked for the proof, separated by commas
(`9.9.9.9,1.1.1.1,8.8.8.8`). At least two must answer and all that answer must agree, so name two
or more run by different companies.

## Whether your routes are authorized

*Find my networks* can also say whether the holder of each verified network authorized the route that
carries it (a ROA, part of RPKI). It is off by default because of terms, not cost: the worldwide list
holds ARIN's authorizations too, and ARIN asks whoever uses them to accept its
[relying party agreement](https://www.arin.net/resources/manage/rpki/rpa.pdf). It allows
informational use and forbids passing the data on for routing. Read it first; if you agree, set:

```bash
ROUTE_AUTHORIZATIONS_URL=https://console.rpki-client.org/vrps.csv
```

The file is fetched whole, once a day, only while somebody has a verified network: about 5 MB
compressed. Only the answer about your own networks is kept.

## Remediation assistant

The remediation assistant is off until an administrator turns it on for an organization, on the
*Remediation assistant* page; its built-in provider needs nothing more. To let an AI model write
the drafts instead, install [Ollama](https://ollama.com) on this computer, which is free, name one
of its models and restart. No provider that charges can be connected.

```bash
ASSISTANT_OLLAMA_MODEL=your-model      # a model Ollama serves on this computer
```

## Cloud connector (AWS)

The cloud connector is off until the platform has an AWS identity of its own in the environment;
AWS's configuration files and profiles are never read. That identity only assumes roles: each
organization connects its account on the *Cloud accounts* page, creates a role with the trust
policy shown there (the platform's identity and the account's own external ID) and the minimal
read policy below, pastes the role's ARN and tests the connection. Only for a platform that serves
one organization, `CLOUD_AWS_KEYS_ORGANIZATION` lets the keys read that organization's account
directly.

```bash
CLOUD_AWS_ACCESS_KEY_ID=your-key-id      # an identity that may call sts:AssumeRole, nothing more
CLOUD_AWS_SECRET_ACCESS_KEY=your-secret
```

The minimal read policy of the role ([ADR 0014](adr/0014-cloud-connector.md)), which every session also carries as its session
policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ExposureReadOnly",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeAddresses",
        "ec2:DescribeInstances",
        "ec2:DescribeRegions",
        "ec2:DescribeSecurityGroups",
        "elasticloadbalancing:DescribeLoadBalancers",
        "rds:DescribeDBInstances",
        "s3:GetAccountPublicAccessBlock",
        "s3:GetBucketAcl",
        "s3:GetBucketLocation",
        "s3:GetBucketOwnershipControls",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketPublicAccessBlock",
        "s3:ListAllMyBuckets"
      ],
      "Resource": "*"
    }
  ]
}
```

An account can also be read for who may spend on AI models. It is off until an administrator turns
it on in the account's settings; the account's page then shows the policy with these permissions
added. None of these calls costs money:

```text
bedrock:GetModelInvocationLoggingConfiguration
budgets:ViewBudget
iam:GetAccessKeyLastUsed
iam:GetAccountAuthorizationDetails
iam:ListAccessKeys
iam:ListServiceSpecificCredentials
```

## Ticket and chat integrations

Ticket and chat integrations read their secrets from the environment, under names that carry each
integration's reference, which its page shows with the steps to set it up in the tool. Restart the
platform after setting them:

```bash
INTEGRATION_7KQ2M9XD_TOKEN=github_pat_your-token    # GitHub: a fine-grained token, Issues read and write
INTEGRATION_7KQ2M9XD_SECRET=your-webhook-secret     # optional: to hear when issues close or reopen
INTEGRATION_3HD8W2PL_USER=you@example.com           # Jira: the account's e-mail address
INTEGRATION_3HD8W2PL_TOKEN=your-api-token           # and its API token
INTEGRATION_5RT6Y7UI_URL=https://hooks.slack.com/services/your-webhook  # Slack or Teams: the address
```
