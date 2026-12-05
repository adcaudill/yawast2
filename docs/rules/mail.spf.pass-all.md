---
layout: doc
title: "SPF Policy Allows Any Sender"
permalink: /rules/mail.spf.pass-all/
section: reference
rule: mail.spf.pass-all
description: "The SPF policy passes mail from any server: it ends in \"+all\" (or \"all\"), or includes a policy that does."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.spf.pass-all</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/290.html">CWE-290</a></p>

## What it means

The SPF policy passes mail from any server: it ends in "+all" (or "all"), or includes a policy that does. Anyone can send mail that passes SPF for the domain, which also lets spoofed mail pass DMARC.

## How to fix it

End the policy with "-all" (or "~all"), and remove includes that pass everyone.

## How yawast finds it

The [`mail.spf`](/checks/#mail.spf) check (SPF policy): Evaluates the mail domain's SPF policy across includes: missing, permanent errors (including more than 10 DNS lookups), and policies that let any sender pass. It runs at the passive level.

## References

- [CWE-290](https://cwe.mitre.org/data/definitions/290.html)

## Related findings

- [No SPF Record](/rules/mail.spf.missing/) (`mail.spf.missing`)
- [SPF Policy Does Not Reject Other Senders](/rules/mail.spf.neutral-all/) (`mail.spf.neutral-all`)
- [SPF Policy Fails to Evaluate](/rules/mail.spf.permerror/) (`mail.spf.permerror`)
- [SPF Policy Uses the Deprecated ptr Mechanism](/rules/mail.spf.ptr/) (`mail.spf.ptr`)
- [SPF Policy Soft-Fails Other Senders](/rules/mail.spf.softfail/) (`mail.spf.softfail`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
