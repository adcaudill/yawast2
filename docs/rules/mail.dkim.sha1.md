---
layout: doc
title: "DKIM Key Allows Only SHA-1 Signatures"
permalink: /rules/mail.dkim.sha1/
section: reference
rule: mail.dkim.sha1
description: "The key's h= tag allows only SHA-1."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.dkim.sha1</code> <span class="badge sev-low">low</span></p>

## What it means

The key's h= tag allows only SHA-1. RFC 8301 forbids SHA-1 DKIM signatures, so receivers treat this selector's signatures as invalid.

## How to fix it

Remove the h= tag, or set h=sha256.

## How yawast finds it

The [`mail.dkim`](/checks/#mail.dkim) check (DKIM keys): Finds DKIM keys at common selectors (and --dkim-selector) and checks their size, hash algorithms, and testing mode. It runs at the passive level.

## Related findings

- [DKIM Key Record Is Invalid](/rules/mail.dkim.invalid/) (`mail.dkim.invalid`)
- [1024-bit DKIM Key](/rules/mail.dkim.key-1024/) (`mail.dkim.key-1024`)
- [DKIM Key Shorter Than 1024 Bits](/rules/mail.dkim.key-broken/) (`mail.dkim.key-broken`)
- [DKIM Key in Testing Mode](/rules/mail.dkim.testing/) (`mail.dkim.testing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
