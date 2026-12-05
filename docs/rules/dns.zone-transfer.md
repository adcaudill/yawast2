---
layout: doc
title: "DNS Zone Transfer Allowed"
permalink: /rules/dns.zone-transfer/
section: reference
rule: dns.zone-transfer
description: "A name server for the domain sends the whole zone to anyone who asks (AXFR)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>dns.zone-transfer</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

A name server for the domain sends the whole zone to anyone who asks (AXFR). The zone lists every name in the domain, including internal hosts, staging and administration sites, and services an attacker would otherwise have to find by guessing. The evidence counts the records and lists some of the names.

## How to fix it

Allow zone transfers only to your secondary name servers, by address (and with TSIG keys): for example, allow-transfer in BIND, or the provider's setting for secondary DNS.

## How yawast finds it

The [`dns.zone-transfer`](/checks/#dns.zone-transfer) check (DNS zone transfer): Asks each of the domain's name servers for a zone transfer (AXFR) and reports those that send it. It runs at the safe level.

## References

- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
