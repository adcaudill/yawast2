---
layout: doc
title: "DMARC Policy Requests No Reports"
permalink: /rules/mail.dmarc.no-reports/
section: reference
rule: mail.dmarc.no-reports
description: "The DMARC record has no rua tag, so the domain receives no aggregate reports and cannot see who sends mail in its name, or whether its own mail passes."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.dmarc.no-reports</code> <span class="badge sev-info">info</span></p>

## What it means

The DMARC record has no rua tag, so the domain receives no aggregate reports and cannot see who sends mail in its name, or whether its own mail passes.

## How to fix it

Add rua=mailto:&lt;address&gt; (or a reporting service's address).

## How yawast finds it

The [`mail.dmarc`](/checks/#mail.dmarc) check (DMARC policy): Checks the mail domain's DMARC policy (missing, invalid, not enforcing, weaker for subdomains, reporting), and that domains which send no mail say so. It runs at the passive level.

## Related findings

- [DMARC Record Is Invalid](/rules/mail.dmarc.invalid/) (`mail.dmarc.invalid`)
- [No DMARC Policy](/rules/mail.dmarc.missing/) (`mail.dmarc.missing`)
- [DMARC Policy Does Not Enforce](/rules/mail.dmarc.not-enforcing/) (`mail.dmarc.not-enforcing`)
- [DMARC Reports Go to an Unauthorized Domain](/rules/mail.dmarc.reports-unauthorized/) (`mail.dmarc.reports-unauthorized`)
- [DMARC Policy Is Weaker for Subdomains](/rules/mail.dmarc.subdomain-weaker/) (`mail.dmarc.subdomain-weaker`)
- [Domain That Sends No Mail Can Be Spoofed](/rules/mail.no-mail.spoofable/) (`mail.no-mail.spoofable`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
