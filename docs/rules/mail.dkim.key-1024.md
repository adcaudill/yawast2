---
layout: doc
title: "1024-bit DKIM Key"
permalink: /rules/mail.dkim.key-1024/
section: reference
rule: mail.dkim.key-1024
description: "A published DKIM key is a 1024-bit RSA key, the minimum RFC 8301 allows, and below current recommendations (2048 bits)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.dkim.key-1024</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/326.html">CWE-326</a></p>

## What it means

A published DKIM key is a 1024-bit RSA key, the minimum RFC 8301 allows, and below current recommendations (2048 bits). Factoring such keys is within reach of well-resourced attackers.

## How to fix it

Rotate to a 2048-bit RSA key under a new selector.

## How yawast finds it

The [`mail.dkim`](/checks/#mail.dkim) check (DKIM keys): Finds DKIM keys at common selectors (and --dkim-selector) and checks their size, hash algorithms, and testing mode. It runs at the passive level.

## References

- [CWE-326](https://cwe.mitre.org/data/definitions/326.html)

## Related findings

- [DKIM Key Record Is Invalid](/rules/mail.dkim.invalid/) (`mail.dkim.invalid`)
- [DKIM Key Shorter Than 1024 Bits](/rules/mail.dkim.key-broken/) (`mail.dkim.key-broken`)
- [DKIM Key Allows Only SHA-1 Signatures](/rules/mail.dkim.sha1/) (`mail.dkim.sha1`)
- [DKIM Key in Testing Mode](/rules/mail.dkim.testing/) (`mail.dkim.testing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
