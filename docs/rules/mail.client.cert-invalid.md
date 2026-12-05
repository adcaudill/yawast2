---
layout: doc
title: "Mail Client Endpoint's Certificate Is Invalid"
permalink: /rules/mail.client.cert-invalid/
section: reference
rule: mail.client.cert-invalid
description: "The endpoint's certificate is not trusted, has expired, or does not name the host."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.client.cert-invalid</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/295.html">CWE-295</a></p>

## What it means

The endpoint's certificate is not trusted, has expired, or does not name the host. Mail clients validate certificates, so users see warnings, which teaches them to accept an attacker's certificate, or cannot connect.

## How to fix it

Install a publicly trusted certificate for the host name clients use, with its full chain.

## How yawast finds it

The [`mail.clients`](/checks/#mail.clients) check (Mail client endpoints): Finds the domain's submission, IMAP, and POP3 endpoints (SRV records, autoconfiguration, usual names) and checks their TLS, login before TLS, and certificates. It runs at the safe level.

## References

- [CWE-295](https://cwe.mitre.org/data/definitions/295.html)

## Related findings

- [Mail Autoconfiguration Tells Clients to Use No TLS](/rules/mail.client.autoconfig-plain/) (`mail.client.autoconfig-plain`)
- [Mail Client Endpoint Without TLS](/rules/mail.client.no-tls/) (`mail.client.no-tls`)
- [Mail Client Endpoint Accepts Login Before TLS](/rules/mail.client.plaintext-auth/) (`mail.client.plaintext-auth`)
- [Mail Client Endpoint's TLS Fails](/rules/mail.client.tls-failed/) (`mail.client.tls-failed`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
