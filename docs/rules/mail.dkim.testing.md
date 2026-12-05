---
layout: doc
title: "DKIM Key in Testing Mode"
permalink: /rules/mail.dkim.testing/
section: reference
rule: mail.dkim.testing
description: "The key has t=y, which asks receivers to treat signature failures as if the mail were unsigned, so DKIM gives little protection."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.dkim.testing</code> <span class="badge sev-info">info</span></p>

## What it means

The key has t=y, which asks receivers to treat signature failures as if the mail were unsigned, so DKIM gives little protection.

## How to fix it

Remove t=y once signing works.

## How yawast finds it

The [`mail.dkim`](/checks/#mail.dkim) check (DKIM keys): Finds DKIM keys at common selectors (and --dkim-selector) and checks their size, hash algorithms, and testing mode. It runs at the passive level.

## Related findings

- [DKIM Key Record Is Invalid](/rules/mail.dkim.invalid/) (`mail.dkim.invalid`)
- [1024-bit DKIM Key](/rules/mail.dkim.key-1024/) (`mail.dkim.key-1024`)
- [DKIM Key Shorter Than 1024 Bits](/rules/mail.dkim.key-broken/) (`mail.dkim.key-broken`)
- [DKIM Key Allows Only SHA-1 Signatures](/rules/mail.dkim.sha1/) (`mail.dkim.sha1`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
