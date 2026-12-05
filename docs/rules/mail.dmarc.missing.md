---
layout: doc
title: "No DMARC Policy"
permalink: /rules/mail.dmarc.missing/
section: reference
rule: mail.dmarc.missing
description: "The domain publishes no DMARC record (at _dmarc.\u003cdomain\u003e, or at its organizational domain)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.dmarc.missing</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/290.html">CWE-290</a></p>

## What it means

The domain publishes no DMARC record (at _dmarc.&lt;domain&gt;, or at its organizational domain). Receivers apply no policy to mail that fails SPF and DKIM alignment, so mail spoofing the domain in the From header, which users see, is delivered.

## How to fix it

Publish "v=DMARC1; p=none; rua=mailto:&lt;reports address&gt;", review the reports, then move to p=quarantine and p=reject.

## How yawast finds it

The [`mail.dmarc`](/checks/#mail.dmarc) check (DMARC policy): Checks the mail domain's DMARC policy (missing, invalid, not enforcing, weaker for subdomains, reporting), and that domains which send no mail say so. It runs at the passive level.

## References

- [RFC 7489](https://www.rfc-editor.org/rfc/rfc7489)
- [CWE-290](https://cwe.mitre.org/data/definitions/290.html)

## Related findings

- [DMARC Record Is Invalid](/rules/mail.dmarc.invalid/) (`mail.dmarc.invalid`)
- [DMARC Policy Requests No Reports](/rules/mail.dmarc.no-reports/) (`mail.dmarc.no-reports`)
- [DMARC Policy Does Not Enforce](/rules/mail.dmarc.not-enforcing/) (`mail.dmarc.not-enforcing`)
- [DMARC Reports Go to an Unauthorized Domain](/rules/mail.dmarc.reports-unauthorized/) (`mail.dmarc.reports-unauthorized`)
- [DMARC Policy Is Weaker for Subdomains](/rules/mail.dmarc.subdomain-weaker/) (`mail.dmarc.subdomain-weaker`)
- [Domain That Sends No Mail Can Be Spoofed](/rules/mail.no-mail.spoofable/) (`mail.no-mail.spoofable`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
