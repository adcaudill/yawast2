---
layout: doc
title: "No MTA-STS or DANE for Inbound Mail"
permalink: /rules/mail.no-transport-security/
section: reference
rule: mail.no-transport-security
description: "The domain receives mail but publishes neither an MTA-STS policy nor DNSSEC-signed DANE records for all of its MX hosts."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.no-transport-security</code> <span class="badge sev-low">low</span></p>

## What it means

The domain receives mail but publishes neither an MTA-STS policy nor DNSSEC-signed DANE records for all of its MX hosts. Sending servers then use STARTTLS opportunistically: an attacker on the path can strip it or present any certificate, and read or alter mail in transit.

## How to fix it

Publish an MTA-STS policy (RFC 8461) in enforce mode, or DANE TLSA records for each MX host in a DNSSEC-signed zone.

## How yawast finds it

The [`mail.transport`](/checks/#mail.transport) check (Mail transport security (MTA-STS, DANE, TLS-RPT)): Checks the mail domain's MTA-STS policy, DANE records on its MX hosts, and TLS-RPT reporting, which protect inbound SMTP from TLS stripping and interception. It runs at the passive level.

## References

- [RFC 8461, SMTP MTA Strict Transport Security](https://www.rfc-editor.org/rfc/rfc8461)

## Related findings

- [DANE Records for an MX Host Without DNSSEC](/rules/mail.dane.unsigned/) (`mail.dane.unsigned`)
- [Invalid MTA-STS Policy](/rules/mail.mta-sts.invalid/) (`mail.mta-sts.invalid`)
- [MTA-STS Policy Does Not Cover Every MX Host](/rules/mail.mta-sts.mx-mismatch/) (`mail.mta-sts.mx-mismatch`)
- [MTA-STS Policy in Testing Mode](/rules/mail.mta-sts.testing/) (`mail.mta-sts.testing`)
- [Invalid TLS-RPT Record](/rules/mail.tls-rpt.invalid/) (`mail.tls-rpt.invalid`)
- [No TLS-RPT Reporting](/rules/mail.tls-rpt.missing/) (`mail.tls-rpt.missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
