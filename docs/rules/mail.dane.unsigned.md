---
layout: doc
title: "DANE Records for an MX Host Without DNSSEC"
permalink: /rules/mail.dane.unsigned/
section: reference
rule: mail.dane.unsigned
description: "An MX host has TLSA records, but they are not DNSSEC-signed (or the resolver did not validate them), so sending servers ignore them."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.dane.unsigned</code> <span class="badge sev-medium">medium</span></p>

## What it means

An MX host has TLSA records, but they are not DNSSEC-signed (or the resolver did not validate them), so sending servers ignore them.

## How to fix it

Sign the MX host's zone with DNSSEC, or remove the TLSA records.

## How yawast finds it

The [`mail.transport`](/checks/#mail.transport) check (Mail transport security (MTA-STS, DANE, TLS-RPT)): Checks the mail domain's MTA-STS policy, DANE records on its MX hosts, and TLS-RPT reporting, which protect inbound SMTP from TLS stripping and interception. It runs at the passive level.

## Related findings

- [Invalid MTA-STS Policy](/rules/mail.mta-sts.invalid/) (`mail.mta-sts.invalid`)
- [MTA-STS Policy Does Not Cover Every MX Host](/rules/mail.mta-sts.mx-mismatch/) (`mail.mta-sts.mx-mismatch`)
- [MTA-STS Policy in Testing Mode](/rules/mail.mta-sts.testing/) (`mail.mta-sts.testing`)
- [No MTA-STS or DANE for Inbound Mail](/rules/mail.no-transport-security/) (`mail.no-transport-security`)
- [Invalid TLS-RPT Record](/rules/mail.tls-rpt.invalid/) (`mail.tls-rpt.invalid`)
- [No TLS-RPT Reporting](/rules/mail.tls-rpt.missing/) (`mail.tls-rpt.missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
