---
layout: doc
title: "DMARC Record Is Invalid"
permalink: /rules/mail.dmarc.invalid/
section: reference
rule: mail.dmarc.invalid
description: "The domain's DMARC record cannot be used (more than one record, not starting with v=DMARC1, no or an invalid policy, or a malformed tag), so receivers apply no DMARC policy."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.dmarc.invalid</code> <span class="badge sev-medium">medium</span></p>

## What it means

The domain's DMARC record cannot be used (more than one record, not starting with v=DMARC1, no or an invalid policy, or a malformed tag), so receivers apply no DMARC policy.

## How to fix it

Publish a single valid record, such as "v=DMARC1; p=quarantine; rua=mailto:&lt;address&gt;".

## How yawast finds it

The [`mail.dmarc`](/checks/#mail.dmarc) check (DMARC policy): Checks the mail domain's DMARC policy (missing, invalid, not enforcing, weaker for subdomains, reporting), and that domains which send no mail say so. It runs at the passive level.

## Related findings

- [No DMARC Policy](/rules/mail.dmarc.missing/) (`mail.dmarc.missing`)
- [DMARC Policy Requests No Reports](/rules/mail.dmarc.no-reports/) (`mail.dmarc.no-reports`)
- [DMARC Policy Does Not Enforce](/rules/mail.dmarc.not-enforcing/) (`mail.dmarc.not-enforcing`)
- [DMARC Reports Go to an Unauthorized Domain](/rules/mail.dmarc.reports-unauthorized/) (`mail.dmarc.reports-unauthorized`)
- [DMARC Policy Is Weaker for Subdomains](/rules/mail.dmarc.subdomain-weaker/) (`mail.dmarc.subdomain-weaker`)
- [Domain That Sends No Mail Can Be Spoofed](/rules/mail.no-mail.spoofable/) (`mail.no-mail.spoofable`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
