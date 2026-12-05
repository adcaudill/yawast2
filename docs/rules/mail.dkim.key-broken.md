---
layout: doc
title: "DKIM Key Shorter Than 1024 Bits"
permalink: /rules/mail.dkim.key-broken/
section: reference
rule: mail.dkim.key-broken
description: "A published DKIM key is an RSA key of fewer than 1024 bits."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.dkim.key-broken</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/326.html">CWE-326</a></p>

## What it means

A published DKIM key is an RSA key of fewer than 1024 bits. Such keys can be factored, letting anyone sign mail as the domain; receivers following RFC 8301 also ignore its signatures.

## How to fix it

Generate a 2048-bit RSA (or Ed25519, alongside RSA) key, publish it under a new selector, and remove this one.

## How yawast finds it

The [`mail.dkim`](/checks/#mail.dkim) check (DKIM keys): Finds DKIM keys at common selectors (and --dkim-selector) and checks their size, hash algorithms, and testing mode. It runs at the passive level.

## References

- [RFC 8301](https://www.rfc-editor.org/rfc/rfc8301)
- [CWE-326](https://cwe.mitre.org/data/definitions/326.html)

## Related findings

- [DKIM Key Record Is Invalid](/rules/mail.dkim.invalid/) (`mail.dkim.invalid`)
- [1024-bit DKIM Key](/rules/mail.dkim.key-1024/) (`mail.dkim.key-1024`)
- [DKIM Key Allows Only SHA-1 Signatures](/rules/mail.dkim.sha1/) (`mail.dkim.sha1`)
- [DKIM Key in Testing Mode](/rules/mail.dkim.testing/) (`mail.dkim.testing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
