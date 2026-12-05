---
layout: doc
title: "Mail Client Endpoint's TLS Fails"
permalink: /rules/mail.client.tls-failed/
section: reference
rule: mail.client.tls-failed
description: "The endpoint offers TLS, but a handshake with a modern client fails."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.client.tls-failed</code> <span class="badge sev-medium">medium</span></p>

## What it means

The endpoint offers TLS, but a handshake with a modern client fails.

## How to fix it

Fix the endpoint's TLS configuration (yawast tls host:port checks it in full).

## How yawast finds it

The [`mail.clients`](/checks/#mail.clients) check (Mail client endpoints): Finds the domain's submission, IMAP, and POP3 endpoints (SRV records, autoconfiguration, usual names) and checks their TLS, login before TLS, and certificates. It runs at the safe level.

## Related findings

- [Mail Autoconfiguration Tells Clients to Use No TLS](/rules/mail.client.autoconfig-plain/) (`mail.client.autoconfig-plain`)
- [Mail Client Endpoint's Certificate Is Invalid](/rules/mail.client.cert-invalid/) (`mail.client.cert-invalid`)
- [Mail Client Endpoint Without TLS](/rules/mail.client.no-tls/) (`mail.client.no-tls`)
- [Mail Client Endpoint Accepts Login Before TLS](/rules/mail.client.plaintext-auth/) (`mail.client.plaintext-auth`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
