---
layout: post
title: "yawast 0.16: signed-in scans, compliance reports, and a lot more testing"
date: 2026-12-16 15:00:00 -0500
author: 'Adam Caudill'
description: yawast 0.16 signs in to nearly any application, frames reports by PCI DSS, OWASP ASVS, NIST SP 800-53 and more, adds an HTML report and SSH scanning, and tests far more of what a penetration tester checks by hand.
---

yawast 0.15 made it practical to run in CI; 0.16 is about how much it tests once it's there. Most of what matters in a web application sits behind a sign-in, and much of what a penetration tester checks by hand (account lockout, password reset, two-factor, one user reaching another's data) needs more than one account to see. This release goes after all of it, and is careful about the application it's testing while it does.

### Signed in, as anyone

- **Nearly any sign-in.** Forms, tokens from OAuth2 or any command, Digest and NTLM, recorded browser sign-ins, passkeys, TOTP, magic links, and credentials from 1Password. Lost sessions are noticed and restored.
- **Several accounts.** Give yawast accounts with roles, and it checks what each can reach of the others', in pages and in APIs.
- **Accounts of its own.** With an inbox to read, yawast can register accounts on the site and use them for the tests you wouldn't want run on yours: lockout, password reset, two-factor bypasses, email changes, and account deletion.

### Testing more

- **Injection, everywhere.** LDAP, NoSQL, second-order SQL, expression language, code, XPath, deserialization, stored XSS, prototype pollution, and more, plus out-of-band testing (`--oob`) for the blind cases.
- **Access control and APIs.** Pages served without the session, records reachable by the wrong account, API operations that don't enforce what their OpenAPI description says, and mass assignment.
- **Protocols.** Request smuggling over HTTP/1.1 and HTTP/2, cache deception, WebSockets, OAuth and OpenID Connect, JWT forgery, and CSRF token validation.
- **SSH and TLS.** `yawast ssh` checks an SSH server without signing in, and TLS scans now give a grade, simulate real clients, and suggest a hardened configuration.

### Reports for the people who need them

`--format html` writes a self-contained report with full evidence, ready to hand over. `--compliance` frames it by PCI DSS v4.0.1, OWASP ASVS 5.0.0, NIST SP 800-53, the OWASP Top 10 and API Security Top 10, or the CWE Top 25, and every rule now has its own page on this site.

### Careful by default

A safety filter, at every level, holds back requests that look destructive: deleting records, signing out, changing passwords or settings, paying, installing plugins. Rate limits are respected, and a target that stops responding is noticed. Checks that confirm a flaw by triggering it, such as HTTP/2 request smuggling, need the new `--level dangerous`, for test systems only.

### Getting it

```sh
brew upgrade yawast
docker pull ghcr.io/adcaudill/yawast
```

Or download it from the [releases page](https://github.com/adcaudill/yawast2/releases/tag/v0.16.0). The full list of changes is in the [changelog](/changelog/).
