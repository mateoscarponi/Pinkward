# Security policy

## Supported versions

The project is pre-1.0. Security fixes are made on the `main` branch and included in the next
release.

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose
**Report a vulnerability**. If that option is not available yet, open an issue that asks for a
private contact, without any technical details.

Include:
- the affected version or commit;
- the component (for example ownership verification, importers, notices);
- steps to reproduce on **your own local deployment**;
- the impact you expect.

## What to expect

| Step | Target |
|------|--------|
| Acknowledgement | within 5 business days |
| Initial assessment and severity | within 10 business days |
| Fix or mitigation for high and critical issues | as fast as possible, normally within 30 days |
| Public advisory | after a fix is available, with credit if you want it |

## Scope

In scope:
- this repository's code and default configuration;
- issues that let a user see or change another organization's data;
- bypasses of ownership verification or of the scope lock;
- SSRF, injection, authentication and authorisation flaws.

Out of scope:
- deployments operated by third parties (report those to their operators);
- findings that require a malicious instance administrator;
- missing security headers on pages that do not exist;
- denial of service through volumetric traffic.

## Safe harbour

We will not pursue legal action for good-faith research that follows this policy:
- test only against a deployment you run yourself;
- do not access other people's data;
- give us a reasonable time to fix the issue before disclosure.

This project never asks anyone to test systems they do not own.
