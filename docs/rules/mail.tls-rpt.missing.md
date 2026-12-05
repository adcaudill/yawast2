---
layout: doc
title: "No TLS-RPT Reporting"
permalink: /rules/mail.tls-rpt.missing/
section: reference
rule: mail.tls-rpt.missing
description: "The domain uses MTA-STS or DANE but publishes no TLS-RPT record (RFC 8460), so it does not learn when sending servers fail to deliver securely, whether from misconfiguration or interference."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.tls-rpt.missing</code> <span class="badge sev-info">info</span></p>

## What it means

The domain uses MTA-STS or DANE but publishes no TLS-RPT record (RFC 8460), so it does not learn when sending servers fail to deliver securely, whether from misconfiguration or interference.

## How to fix it

Publish a TXT record at _smtp._tls.&lt;domain&gt;: "v=TLSRPTv1; rua=mailto:tls-reports@&lt;domain&gt;".

## How yawast finds it

The [`mail.transport`](/checks/#mail.transport) check (Mail transport security (MTA-STS, DANE, TLS-RPT)): Checks the mail domain's MTA-STS policy, DANE records on its MX hosts, and TLS-RPT reporting, which protect inbound SMTP from TLS stripping and interception. It runs at the passive level.

## Related findings

- [DANE Records for an MX Host Without DNSSEC](/rules/mail.dane.unsigned/) (`mail.dane.unsigned`)
- [Invalid MTA-STS Policy](/rules/mail.mta-sts.invalid/) (`mail.mta-sts.invalid`)
- [MTA-STS Policy Does Not Cover Every MX Host](/rules/mail.mta-sts.mx-mismatch/) (`mail.mta-sts.mx-mismatch`)
- [MTA-STS Policy in Testing Mode](/rules/mail.mta-sts.testing/) (`mail.mta-sts.testing`)
- [No MTA-STS or DANE for Inbound Mail](/rules/mail.no-transport-security/) (`mail.no-transport-security`)
- [Invalid TLS-RPT Record](/rules/mail.tls-rpt.invalid/) (`mail.tls-rpt.invalid`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
