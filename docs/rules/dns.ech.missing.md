---
layout: doc
title: "No Encrypted Client Hello"
permalink: /rules/dns.ech.missing/
section: reference
rule: dns.ech.missing
description: "The host publishes no Encrypted Client Hello (ECH) configuration in a DNS HTTPS record, so browsers send the site's name unencrypted at the start of every TLS connection (server name indication), where anyone on the network path can see which site a user visits, and block or log it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>dns.ech.missing</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

The host publishes no Encrypted Client Hello (ECH) configuration in a DNS HTTPS record, so browsers send the site's name unencrypted at the start of every TLS connection (server name indication), where anyone on the network path can see which site a user visits, and block or log it. OWASP ASVS asks for ECH at level 3 (V12.1.5).

## How to fix it

Enable ECH where your CDN or TLS terminator supports it (Cloudflare, and recent nginx, BoringSSL, and OpenSSL builds), which publishes the configuration in the host's HTTPS record; with DNSSEC, ideally.

## How yawast finds it

The [`dns.records`](/checks/#dns.records) check (DNS records): Records the host's addresses (reverse DNS, network owner) and the TXT, MX, and NS records of the host and its domain. It runs at the passive level.

## References

- [IETF - TLS Encrypted Client Hello](https://datatracker.ietf.org/doc/draft-ietf-tls-esni/)
- [OWASP ASVS 5.0 - V12.1.5](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
