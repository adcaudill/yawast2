---
layout: doc
title: "SPF Policy Fails to Evaluate"
permalink: /rules/mail.spf.permerror/
section: reference
rule: mail.spf.permerror
description: "The SPF policy has a permanent error, so receivers treat it as invalid: more than one record, an invalid term, more than 10 DNS-querying terms (include, a, mx, ptr, exists, redirect, counted across includes), more than two lookups that return nothing, an include or redirect to a domain without SPF, or a loop."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.spf.permerror</code> <span class="badge sev-medium">medium</span></p>

## What it means

The SPF policy has a permanent error, so receivers treat it as invalid: more than one record, an invalid term, more than 10 DNS-querying terms (include, a, mx, ptr, exists, redirect, counted across includes), more than two lookups that return nothing, an include or redirect to a domain without SPF, or a loop. The domain's mail then fails SPF, and spoofed mail is not rejected on SPF grounds.

## How to fix it

Fix the reported problem. To stay under 10 lookups, remove includes for services no longer used, or replace includes with ip4 and ip6 ranges.

## How yawast finds it

The [`mail.spf`](/checks/#mail.spf) check (SPF policy): Evaluates the mail domain's SPF policy across includes: missing, permanent errors (including more than 10 DNS lookups), and policies that let any sender pass. It runs at the passive level.

## References

- [RFC 7208 section 4.6.4](https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4)

## Related findings

- [No SPF Record](/rules/mail.spf.missing/) (`mail.spf.missing`)
- [SPF Policy Does Not Reject Other Senders](/rules/mail.spf.neutral-all/) (`mail.spf.neutral-all`)
- [SPF Policy Allows Any Sender](/rules/mail.spf.pass-all/) (`mail.spf.pass-all`)
- [SPF Policy Uses the Deprecated ptr Mechanism](/rules/mail.spf.ptr/) (`mail.spf.ptr`)
- [SPF Policy Soft-Fails Other Senders](/rules/mail.spf.softfail/) (`mail.spf.softfail`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
