---
layout: doc
title: "DMARC Policy Is Weaker for Subdomains"
permalink: /rules/mail.dmarc.subdomain-weaker/
section: reference
rule: mail.dmarc.subdomain-weaker
description: "The record's subdomain policy (sp) is weaker than its policy (p), so mail spoofing subdomains that publish no record of their own, including ones that do not exist, is treated more leniently than mail spoofing the domain."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.dmarc.subdomain-weaker</code> <span class="badge sev-low">low</span></p>

## What it means

The record's subdomain policy (sp) is weaker than its policy (p), so mail spoofing subdomains that publish no record of their own, including ones that do not exist, is treated more leniently than mail spoofing the domain.

## How to fix it

Set sp to the same policy as p, or remove sp.

## How yawast finds it

The [`mail.dmarc`](/checks/#mail.dmarc) check (DMARC policy): Checks the mail domain's DMARC policy (missing, invalid, not enforcing, weaker for subdomains, reporting), and that domains which send no mail say so. It runs at the passive level.

## Related findings

- [DMARC Record Is Invalid](/rules/mail.dmarc.invalid/) (`mail.dmarc.invalid`)
- [No DMARC Policy](/rules/mail.dmarc.missing/) (`mail.dmarc.missing`)
- [DMARC Policy Requests No Reports](/rules/mail.dmarc.no-reports/) (`mail.dmarc.no-reports`)
- [DMARC Policy Does Not Enforce](/rules/mail.dmarc.not-enforcing/) (`mail.dmarc.not-enforcing`)
- [DMARC Reports Go to an Unauthorized Domain](/rules/mail.dmarc.reports-unauthorized/) (`mail.dmarc.reports-unauthorized`)
- [Domain That Sends No Mail Can Be Spoofed](/rules/mail.no-mail.spoofable/) (`mail.no-mail.spoofable`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
