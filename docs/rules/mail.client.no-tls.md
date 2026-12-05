---
layout: doc
title: "Mail Client Endpoint Without TLS"
permalink: /rules/mail.client.no-tls/
section: reference
rule: mail.client.no-tls
description: "A submission, IMAP, or POP3 endpoint published for the domain does not offer TLS (STARTTLS), so users' passwords and mail cross the network in plaintext."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.client.no-tls</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/319.html">CWE-319</a></p>

## What it means

A submission, IMAP, or POP3 endpoint published for the domain does not offer TLS (STARTTLS), so users' passwords and mail cross the network in plaintext.

## How to fix it

Offer implicit TLS (ports 465, 993, 995) or STARTTLS, and require it before login (RFC 8314).

## How yawast finds it

The [`mail.clients`](/checks/#mail.clients) check (Mail client endpoints): Finds the domain's submission, IMAP, and POP3 endpoints (SRV records, autoconfiguration, usual names) and checks their TLS, login before TLS, and certificates. It runs at the safe level.

## References

- [RFC 8314](https://www.rfc-editor.org/rfc/rfc8314)
- [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

## Related findings

- [Mail Autoconfiguration Tells Clients to Use No TLS](/rules/mail.client.autoconfig-plain/) (`mail.client.autoconfig-plain`)
- [Mail Client Endpoint's Certificate Is Invalid](/rules/mail.client.cert-invalid/) (`mail.client.cert-invalid`)
- [Mail Client Endpoint Accepts Login Before TLS](/rules/mail.client.plaintext-auth/) (`mail.client.plaintext-auth`)
- [Mail Client Endpoint's TLS Fails](/rules/mail.client.tls-failed/) (`mail.client.tls-failed`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
