---
layout: doc
title: "DANE TLSA Records Do Not Match the Certificate"
permalink: /rules/tls.dane.mismatch/
section: reference
rule: tls.dane.mismatch
description: "The service publishes TLSA records (DANE), but none matches the certificate chain it serves."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.dane.mismatch</code> <span class="badge sev-high">high</span></p>

## What it means

The service publishes TLSA records (DANE), but none matches the certificate chain it serves. Clients that enforce DANE (most mail servers that support it) refuse to connect, so mail to the domain bounces or queues; often a certificate or key was replaced without updating the records.

## How to fix it

Publish TLSA records for the current certificate or key before deploying it (a "3 1 1" record for the key survives renewals that keep the key), and remove stale ones.

## How yawast finds it

The [`tls.dane`](/checks/#tls.dane) check (DANE TLSA records): Validates the service's TLSA records against its certificate chain and checks their DNSSEC signatures. It runs at the passive level.

## References

- [RFC 7671, DANE operational guidance](https://www.rfc-editor.org/rfc/rfc7671)

## Related findings

- [DANE TLSA Records Without DNSSEC](/rules/tls.dane.unsigned/) (`tls.dane.unsigned`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
