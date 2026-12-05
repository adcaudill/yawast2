---
layout: doc
title: "DANE TLSA Records Without DNSSEC"
permalink: /rules/tls.dane.unsigned/
section: reference
rule: tls.dane.unsigned
description: "The service publishes TLSA records, but they are not DNSSEC-signed (or the resolver did not validate them), so clients ignore them and DANE gives no protection."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.dane.unsigned</code> <span class="badge sev-medium">medium</span></p>

## What it means

The service publishes TLSA records, but they are not DNSSEC-signed (or the resolver did not validate them), so clients ignore them and DANE gives no protection.

## How to fix it

Sign the zone with DNSSEC, or remove the TLSA records.

## How yawast finds it

The [`tls.dane`](/checks/#tls.dane) check (DANE TLSA records): Validates the service's TLSA records against its certificate chain and checks their DNSSEC signatures. It runs at the passive level.

## Related findings

- [DANE TLSA Records Do Not Match the Certificate](/rules/tls.dane.mismatch/) (`tls.dane.mismatch`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
