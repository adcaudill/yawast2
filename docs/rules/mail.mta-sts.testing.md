---
layout: doc
title: "MTA-STS Policy in Testing Mode"
permalink: /rules/mail.mta-sts.testing/
section: reference
rule: mail.mta-sts.testing
description: "The MTA-STS policy's mode is testing: sending servers report failures (through TLS-RPT) but still deliver without TLS, so the policy does not yet protect mail."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.mta-sts.testing</code> <span class="badge sev-info">info</span></p>

## What it means

The MTA-STS policy's mode is testing: sending servers report failures (through TLS-RPT) but still deliver without TLS, so the policy does not yet protect mail.

## How to fix it

Once reports show no failures, change the mode to enforce (and the policy id).

## How yawast finds it

The [`mail.transport`](/checks/#mail.transport) check (Mail transport security (MTA-STS, DANE, TLS-RPT)): Checks the mail domain's MTA-STS policy, DANE records on its MX hosts, and TLS-RPT reporting, which protect inbound SMTP from TLS stripping and interception. It runs at the passive level.

## Related findings

- [DANE Records for an MX Host Without DNSSEC](/rules/mail.dane.unsigned/) (`mail.dane.unsigned`)
- [Invalid MTA-STS Policy](/rules/mail.mta-sts.invalid/) (`mail.mta-sts.invalid`)
- [MTA-STS Policy Does Not Cover Every MX Host](/rules/mail.mta-sts.mx-mismatch/) (`mail.mta-sts.mx-mismatch`)
- [No MTA-STS or DANE for Inbound Mail](/rules/mail.no-transport-security/) (`mail.no-transport-security`)
- [Invalid TLS-RPT Record](/rules/mail.tls-rpt.invalid/) (`mail.tls-rpt.invalid`)
- [No TLS-RPT Reporting](/rules/mail.tls-rpt.missing/) (`mail.tls-rpt.missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
