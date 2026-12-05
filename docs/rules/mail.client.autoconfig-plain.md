---
layout: doc
title: "Mail Autoconfiguration Tells Clients to Use No TLS"
permalink: /rules/mail.client.autoconfig-plain/
section: reference
rule: mail.client.autoconfig-plain
description: "The domain's autoconfiguration file (autoconfig.\u003cdomain\u003e, used by Thunderbird and other clients) configures a server with socketType plain, so clients set up from it send passwords and mail in plaintext."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.client.autoconfig-plain</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/319.html">CWE-319</a></p>

## What it means

The domain's autoconfiguration file (autoconfig.&lt;domain&gt;, used by Thunderbird and other clients) configures a server with socketType plain, so clients set up from it send passwords and mail in plaintext.

## How to fix it

Set socketType to SSL (implicit TLS) or STARTTLS for every server in the file.

## How yawast finds it

The [`mail.clients`](/checks/#mail.clients) check (Mail client endpoints): Finds the domain's submission, IMAP, and POP3 endpoints (SRV records, autoconfiguration, usual names) and checks their TLS, login before TLS, and certificates. It runs at the safe level.

## References

- [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

## Related findings

- [Mail Client Endpoint's Certificate Is Invalid](/rules/mail.client.cert-invalid/) (`mail.client.cert-invalid`)
- [Mail Client Endpoint Without TLS](/rules/mail.client.no-tls/) (`mail.client.no-tls`)
- [Mail Client Endpoint Accepts Login Before TLS](/rules/mail.client.plaintext-auth/) (`mail.client.plaintext-auth`)
- [Mail Client Endpoint's TLS Fails](/rules/mail.client.tls-failed/) (`mail.client.tls-failed`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
