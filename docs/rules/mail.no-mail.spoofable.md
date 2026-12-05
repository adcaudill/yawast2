---
layout: doc
title: "Domain That Sends No Mail Can Be Spoofed"
permalink: /rules/mail.no-mail.spoofable/
section: reference
rule: mail.no-mail.spoofable
description: "The domain receives no mail (no MX records) and its SPF record authorizes no senders, or it has none, but it does not publish both \"v=spf1 -all\" and a DMARC policy of p=reject."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.no-mail.spoofable</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/290.html">CWE-290</a></p>

## What it means

The domain receives no mail (no MX records) and its SPF record authorizes no senders, or it has none, but it does not publish both "v=spf1 -all" and a DMARC policy of p=reject. Mail spoofing it, such as phishing that uses a brand's parked or web-only domain, is delivered.

## How to fix it

Publish "v=spf1 -all", "v=DMARC1; p=reject" at _dmarc, and a null MX ("0 ."), which together tell receivers that the domain sends and receives no mail.

## How yawast finds it

The [`mail.dmarc`](/checks/#mail.dmarc) check (DMARC policy): Checks the mail domain's DMARC policy (missing, invalid, not enforcing, weaker for subdomains, reporting), and that domains which send no mail say so. It runs at the passive level.

## References

- [M3AAWG: Protecting Parked Domains](https://www.m3aawg.org/sites/default/files/m3aawg_parked_domains_bp-2015-12.pdf)
- [CWE-290](https://cwe.mitre.org/data/definitions/290.html)

## Related findings

- [DMARC Record Is Invalid](/rules/mail.dmarc.invalid/) (`mail.dmarc.invalid`)
- [No DMARC Policy](/rules/mail.dmarc.missing/) (`mail.dmarc.missing`)
- [DMARC Policy Requests No Reports](/rules/mail.dmarc.no-reports/) (`mail.dmarc.no-reports`)
- [DMARC Policy Does Not Enforce](/rules/mail.dmarc.not-enforcing/) (`mail.dmarc.not-enforcing`)
- [DMARC Reports Go to an Unauthorized Domain](/rules/mail.dmarc.reports-unauthorized/) (`mail.dmarc.reports-unauthorized`)
- [DMARC Policy Is Weaker for Subdomains](/rules/mail.dmarc.subdomain-weaker/) (`mail.dmarc.subdomain-weaker`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
