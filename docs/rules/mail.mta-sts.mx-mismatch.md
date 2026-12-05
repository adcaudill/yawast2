---
layout: doc
title: "MTA-STS Policy Does Not Cover Every MX Host"
permalink: /rules/mail.mta-sts.mx-mismatch/
section: reference
rule: mail.mta-sts.mx-mismatch
description: "Some of the domain's MX hosts match none of the MTA-STS policy's mx patterns."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.mta-sts.mx-mismatch</code> <span class="badge sev-medium">medium</span></p>

## What it means

Some of the domain's MX hosts match none of the MTA-STS policy's mx patterns. In enforce mode, sending servers will not deliver to them; in testing mode, they report failures.

## How to fix it

Add mx patterns covering every MX host (a wildcard matches one label), then change the policy id.

## How yawast finds it

The [`mail.transport`](/checks/#mail.transport) check (Mail transport security (MTA-STS, DANE, TLS-RPT)): Checks the mail domain's MTA-STS policy, DANE records on its MX hosts, and TLS-RPT reporting, which protect inbound SMTP from TLS stripping and interception. It runs at the passive level.

## Related findings

- [DANE Records for an MX Host Without DNSSEC](/rules/mail.dane.unsigned/) (`mail.dane.unsigned`)
- [Invalid MTA-STS Policy](/rules/mail.mta-sts.invalid/) (`mail.mta-sts.invalid`)
- [MTA-STS Policy in Testing Mode](/rules/mail.mta-sts.testing/) (`mail.mta-sts.testing`)
- [No MTA-STS or DANE for Inbound Mail](/rules/mail.no-transport-security/) (`mail.no-transport-security`)
- [Invalid TLS-RPT Record](/rules/mail.tls-rpt.invalid/) (`mail.tls-rpt.invalid`)
- [No TLS-RPT Reporting](/rules/mail.tls-rpt.missing/) (`mail.tls-rpt.missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
