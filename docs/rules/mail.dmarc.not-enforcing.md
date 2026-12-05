---
layout: doc
title: "DMARC Policy Does Not Enforce"
permalink: /rules/mail.dmarc.not-enforcing/
section: reference
rule: mail.dmarc.not-enforcing
description: "The DMARC policy is p=none (monitoring only), or applies to only part of the mail (pct below 100): receivers deliver mail that spoofs the domain as if there were no policy."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.dmarc.not-enforcing</code> <span class="badge sev-low">low</span></p>

## What it means

The DMARC policy is p=none (monitoring only), or applies to only part of the mail (pct below 100): receivers deliver mail that spoofs the domain as if there were no policy.

## How to fix it

Once reports show the domain's legitimate mail passes, move to p=quarantine and then p=reject, with pct=100.

## How yawast finds it

The [`mail.dmarc`](/checks/#mail.dmarc) check (DMARC policy): Checks the mail domain's DMARC policy (missing, invalid, not enforcing, weaker for subdomains, reporting), and that domains which send no mail say so. It runs at the passive level.

## Related findings

- [DMARC Record Is Invalid](/rules/mail.dmarc.invalid/) (`mail.dmarc.invalid`)
- [No DMARC Policy](/rules/mail.dmarc.missing/) (`mail.dmarc.missing`)
- [DMARC Policy Requests No Reports](/rules/mail.dmarc.no-reports/) (`mail.dmarc.no-reports`)
- [DMARC Reports Go to an Unauthorized Domain](/rules/mail.dmarc.reports-unauthorized/) (`mail.dmarc.reports-unauthorized`)
- [DMARC Policy Is Weaker for Subdomains](/rules/mail.dmarc.subdomain-weaker/) (`mail.dmarc.subdomain-weaker`)
- [Domain That Sends No Mail Can Be Spoofed](/rules/mail.no-mail.spoofable/) (`mail.no-mail.spoofable`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
