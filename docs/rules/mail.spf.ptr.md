---
layout: doc
title: "SPF Policy Uses the Deprecated ptr Mechanism"
permalink: /rules/mail.spf.ptr/
section: reference
rule: mail.spf.ptr
description: "The ptr mechanism is slow, unreliable, and deprecated (RFC 7208 section 5.5); many receivers skip it, so the servers it matches may fail SPF."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.spf.ptr</code> <span class="badge sev-info">info</span></p>

## What it means

The ptr mechanism is slow, unreliable, and deprecated (RFC 7208 section 5.5); many receivers skip it, so the servers it matches may fail SPF.

## How to fix it

Replace ptr with ip4, ip6, a, or include mechanisms.

## How yawast finds it

The [`mail.spf`](/checks/#mail.spf) check (SPF policy): Evaluates the mail domain's SPF policy across includes: missing, permanent errors (including more than 10 DNS lookups), and policies that let any sender pass. It runs at the passive level.

## Related findings

- [No SPF Record](/rules/mail.spf.missing/) (`mail.spf.missing`)
- [SPF Policy Does Not Reject Other Senders](/rules/mail.spf.neutral-all/) (`mail.spf.neutral-all`)
- [SPF Policy Allows Any Sender](/rules/mail.spf.pass-all/) (`mail.spf.pass-all`)
- [SPF Policy Fails to Evaluate](/rules/mail.spf.permerror/) (`mail.spf.permerror`)
- [SPF Policy Soft-Fails Other Senders](/rules/mail.spf.softfail/) (`mail.spf.softfail`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
