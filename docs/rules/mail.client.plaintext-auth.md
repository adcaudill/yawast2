---
layout: doc
title: "Mail Client Endpoint Accepts Login Before TLS"
permalink: /rules/mail.client.plaintext-auth/
section: reference
rule: mail.client.plaintext-auth
description: "The endpoint offers login before STARTTLS (IMAP without LOGINDISABLED, POP3 USER or SASL, SMTP AUTH), so a client that does not upgrade, or an attacker who strips the STARTTLS offer, gets the password in plaintext."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.client.plaintext-auth</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/319.html">CWE-319</a></p>

## What it means

The endpoint offers login before STARTTLS (IMAP without LOGINDISABLED, POP3 USER or SASL, SMTP AUTH), so a client that does not upgrade, or an attacker who strips the STARTTLS offer, gets the password in plaintext.

## How to fix it

Refuse login until TLS is in place (Dovecot disable_plaintext_auth = yes; Postfix smtpd_tls_auth_only = yes), or use implicit TLS ports.

## How yawast finds it

The [`mail.clients`](/checks/#mail.clients) check (Mail client endpoints): Finds the domain's submission, IMAP, and POP3 endpoints (SRV records, autoconfiguration, usual names) and checks their TLS, login before TLS, and certificates. It runs at the safe level.

## References

- [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

## Related findings

- [Mail Autoconfiguration Tells Clients to Use No TLS](/rules/mail.client.autoconfig-plain/) (`mail.client.autoconfig-plain`)
- [Mail Client Endpoint's Certificate Is Invalid](/rules/mail.client.cert-invalid/) (`mail.client.cert-invalid`)
- [Mail Client Endpoint Without TLS](/rules/mail.client.no-tls/) (`mail.client.no-tls`)
- [Mail Client Endpoint's TLS Fails](/rules/mail.client.tls-failed/) (`mail.client.tls-failed`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
