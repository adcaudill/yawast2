---
layout: doc
title: "DMARC Reports Go to an Unauthorized Domain"
permalink: /rules/mail.dmarc.reports-unauthorized/
section: reference
rule: mail.dmarc.reports-unauthorized
description: "The record sends reports to an address on another domain that has not published the authorization record (\u003cdomain\u003e._report._dmarc.\u003ctheir domain\u003e) required by RFC 7489 section 7.1, so receivers send those reports nowhere."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.dmarc.reports-unauthorized</code> <span class="badge sev-low">low</span></p>

## What it means

The record sends reports to an address on another domain that has not published the authorization record (&lt;domain&gt;._report._dmarc.&lt;their domain&gt;) required by RFC 7489 section 7.1, so receivers send those reports nowhere.

## How to fix it

Ask the report receiver to publish the authorization record, or use an address on the domain.

## How yawast finds it

The [`mail.dmarc`](/checks/#mail.dmarc) check (DMARC policy): Checks the mail domain's DMARC policy (missing, invalid, not enforcing, weaker for subdomains, reporting), and that domains which send no mail say so. It runs at the passive level.

## References

- [RFC 7489 section 7.1](https://www.rfc-editor.org/rfc/rfc7489#section-7.1)

## Related findings

- [DMARC Record Is Invalid](/rules/mail.dmarc.invalid/) (`mail.dmarc.invalid`)
- [No DMARC Policy](/rules/mail.dmarc.missing/) (`mail.dmarc.missing`)
- [DMARC Policy Requests No Reports](/rules/mail.dmarc.no-reports/) (`mail.dmarc.no-reports`)
- [DMARC Policy Does Not Enforce](/rules/mail.dmarc.not-enforcing/) (`mail.dmarc.not-enforcing`)
- [DMARC Policy Is Weaker for Subdomains](/rules/mail.dmarc.subdomain-weaker/) (`mail.dmarc.subdomain-weaker`)
- [Domain That Sends No Mail Can Be Spoofed](/rules/mail.no-mail.spoofable/) (`mail.no-mail.spoofable`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
