---
layout: doc
title: "DNSSEC Not Enabled"
permalink: /rules/dns.dnssec.missing/
section: reference
rule: dns.dnssec.missing
description: "The domain publishes no DNSKEY records, so its DNS answers are not signed and resolvers cannot detect forged or altered responses."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>dns.dnssec.missing</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/345.html">CWE-345</a></p>

## What it means

The domain publishes no DNSKEY records, so its DNS answers are not signed and resolvers cannot detect forged or altered responses.

## How to fix it

Enable DNSSEC at your DNS provider and publish the DS record with your registrar.

## How yawast finds it

The [`dns.dnssec`](/checks/#dns.dnssec) check (DNSSEC): Checks whether the domain publishes DNSKEY records (DNSSEC). It runs at the passive level.

## References

- [CWE-345](https://cwe.mitre.org/data/definitions/345.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
