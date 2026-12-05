---
layout: doc
title: "SPF Policy Soft-Fails Other Senders"
permalink: /rules/mail.spf.softfail/
section: reference
rule: mail.spf.softfail
description: "The SPF policy ends in \"~all\": mail from servers it does not list is accepted but marked."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.spf.softfail</code> <span class="badge sev-info">info</span></p>

## What it means

The SPF policy ends in "~all": mail from servers it does not list is accepted but marked. This is common and sound while a DMARC policy of quarantine or reject acts on the failures; on its own it protects little.

## How to fix it

Rely on an enforcing DMARC policy, or end the policy with "-all".

## How yawast finds it

The [`mail.spf`](/checks/#mail.spf) check (SPF policy): Evaluates the mail domain's SPF policy across includes: missing, permanent errors (including more than 10 DNS lookups), and policies that let any sender pass. It runs at the passive level.

## Related findings

- [No SPF Record](/rules/mail.spf.missing/) (`mail.spf.missing`)
- [SPF Policy Does Not Reject Other Senders](/rules/mail.spf.neutral-all/) (`mail.spf.neutral-all`)
- [SPF Policy Allows Any Sender](/rules/mail.spf.pass-all/) (`mail.spf.pass-all`)
- [SPF Policy Fails to Evaluate](/rules/mail.spf.permerror/) (`mail.spf.permerror`)
- [SPF Policy Uses the Deprecated ptr Mechanism](/rules/mail.spf.ptr/) (`mail.spf.ptr`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
