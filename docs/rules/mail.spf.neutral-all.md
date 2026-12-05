---
layout: doc
title: "SPF Policy Does Not Reject Other Senders"
permalink: /rules/mail.spf.neutral-all/
section: reference
rule: mail.spf.neutral-all
description: "The SPF policy ends in \"?all\", or has no \"all\" mechanism and no redirect: mail from servers it does not list gets a neutral result, which receivers treat as if there were no SPF."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.spf.neutral-all</code> <span class="badge sev-low">low</span></p>

## What it means

The SPF policy ends in "?all", or has no "all" mechanism and no redirect: mail from servers it does not list gets a neutral result, which receivers treat as if there were no SPF.

## How to fix it

End the policy with "-all" (or "~all" while DMARC enforces).

## How yawast finds it

The [`mail.spf`](/checks/#mail.spf) check (SPF policy): Evaluates the mail domain's SPF policy across includes: missing, permanent errors (including more than 10 DNS lookups), and policies that let any sender pass. It runs at the passive level.

## Related findings

- [No SPF Record](/rules/mail.spf.missing/) (`mail.spf.missing`)
- [SPF Policy Allows Any Sender](/rules/mail.spf.pass-all/) (`mail.spf.pass-all`)
- [SPF Policy Fails to Evaluate](/rules/mail.spf.permerror/) (`mail.spf.permerror`)
- [SPF Policy Uses the Deprecated ptr Mechanism](/rules/mail.spf.ptr/) (`mail.spf.ptr`)
- [SPF Policy Soft-Fails Other Senders](/rules/mail.spf.softfail/) (`mail.spf.softfail`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
