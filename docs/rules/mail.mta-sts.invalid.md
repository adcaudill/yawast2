---
layout: doc
title: "Invalid MTA-STS Policy"
permalink: /rules/mail.mta-sts.invalid/
section: reference
rule: mail.mta-sts.invalid
description: "The domain announces MTA-STS (a _mta-sts TXT record), but the policy is unusable: missing or malformed, or served from a host whose certificate sending servers will not accept."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.mta-sts.invalid</code> <span class="badge sev-medium">medium</span></p>

## What it means

The domain announces MTA-STS (a _mta-sts TXT record), but the policy is unusable: missing or malformed, or served from a host whose certificate sending servers will not accept. Senders then deliver without it.

## How to fix it

Serve a valid policy at https://mta-sts.&lt;domain&gt;/.well-known/mta-sts.txt (text/plain, no redirects) with a publicly trusted certificate for mta-sts.&lt;domain&gt;.

## How yawast finds it

The [`mail.transport`](/checks/#mail.transport) check (Mail transport security (MTA-STS, DANE, TLS-RPT)): Checks the mail domain's MTA-STS policy, DANE records on its MX hosts, and TLS-RPT reporting, which protect inbound SMTP from TLS stripping and interception. It runs at the passive level.

## Related findings

- [DANE Records for an MX Host Without DNSSEC](/rules/mail.dane.unsigned/) (`mail.dane.unsigned`)
- [MTA-STS Policy Does Not Cover Every MX Host](/rules/mail.mta-sts.mx-mismatch/) (`mail.mta-sts.mx-mismatch`)
- [MTA-STS Policy in Testing Mode](/rules/mail.mta-sts.testing/) (`mail.mta-sts.testing`)
- [No MTA-STS or DANE for Inbound Mail](/rules/mail.no-transport-security/) (`mail.no-transport-security`)
- [Invalid TLS-RPT Record](/rules/mail.tls-rpt.invalid/) (`mail.tls-rpt.invalid`)
- [No TLS-RPT Reporting](/rules/mail.tls-rpt.missing/) (`mail.tls-rpt.missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
