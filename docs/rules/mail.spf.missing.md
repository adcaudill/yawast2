---
layout: doc
title: "No SPF Record"
permalink: /rules/mail.spf.missing/
section: reference
rule: mail.spf.missing
description: "The domain publishes no SPF record, so receiving servers cannot tell which servers may send mail for it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.spf.missing</code> <span class="badge sev-medium">medium</span></p>

## What it means

The domain publishes no SPF record, so receiving servers cannot tell which servers may send mail for it. Without SPF (and DKIM), DMARC cannot pass for the domain's mail, and spoofed mail is harder to reject.

## How to fix it

Publish a TXT record such as "v=spf1 include:&lt;provider&gt; -all" listing the servers and services that send the domain's mail.

## How yawast finds it

The [`mail.spf`](/checks/#mail.spf) check (SPF policy): Evaluates the mail domain's SPF policy across includes: missing, permanent errors (including more than 10 DNS lookups), and policies that let any sender pass. It runs at the passive level.

## References

- [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208)

## Related findings

- [SPF Policy Does Not Reject Other Senders](/rules/mail.spf.neutral-all/) (`mail.spf.neutral-all`)
- [SPF Policy Allows Any Sender](/rules/mail.spf.pass-all/) (`mail.spf.pass-all`)
- [SPF Policy Fails to Evaluate](/rules/mail.spf.permerror/) (`mail.spf.permerror`)
- [SPF Policy Uses the Deprecated ptr Mechanism](/rules/mail.spf.ptr/) (`mail.spf.ptr`)
- [SPF Policy Soft-Fails Other Senders](/rules/mail.spf.softfail/) (`mail.spf.softfail`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
