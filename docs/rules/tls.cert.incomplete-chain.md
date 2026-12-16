---
layout: doc
title: "Incomplete Certificate Chain"
permalink: /rules/tls.cert.incomplete-chain/
section: reference
rule: tls.cert.incomplete-chain
description: "The server does not send all the intermediate certificates needed to reach a trusted root."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.cert.incomplete-chain</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/295.html">CWE-295</a></p>

## What it means

The server does not send all the intermediate certificates needed to reach a trusted root. Browsers often recover by fetching them, but many other clients (mobile apps, command-line tools, servers) fail.

## How to fix it

Configure the server to send the full chain (leaf and every intermediate).

## How yawast finds it

The [`tls.certificate`](/checks/#tls.certificate) check (TLS certificate): Checks the server's certificate and chain: dates, host name, trust and distrusted CAs, keys (including ROCA and P-256 CA keys Chrome will distrust), signatures, CA/Browser Forum limits, Certificate Transparency, and Must-Staple. It runs at the passive level.

## References

- [CWE-295](https://cwe.mitre.org/data/definitions/295.html)

## Related findings

- [Certificate Authority Distrusted for New Certificates Soon](/rules/tls.cert.ca-distrust-upcoming/) (`tls.cert.ca-distrust-upcoming`)
- [Certificate Chain Problems](/rules/tls.cert.chain-issues/) (`tls.cert.chain-issues`)
- [Certificate Not Logged in Certificate Transparency](/rules/tls.cert.ct-missing/) (`tls.cert.ct-missing`)
- [Certificate Key From Debian's Broken OpenSSL](/rules/tls.cert.debian-weak-key/) (`tls.cert.debian-weak-key`)
- [Certificate From a Distrusted CA](/rules/tls.cert.distrusted-ca/) (`tls.cert.distrusted-ca`)
- [Certificate Expired](/rules/tls.cert.expired/) (`tls.cert.expired`)
- [Certificate Expiring Soon](/rules/tls.cert.expiring/) (`tls.cert.expiring`)
- [Certificate Does Not Match the Host Name](/rules/tls.cert.hostname-mismatch/) (`tls.cert.hostname-mismatch`)
- [Must-Staple Certificate Without a Stapled OCSP Response](/rules/tls.cert.must-staple/) (`tls.cert.must-staple`)
- [Certificate Has No Revocation Information](/rules/tls.cert.no-revocation-info/) (`tls.cert.no-revocation-info`)
- [Certificate Has No Subject Alternative Names](/rules/tls.cert.no-san/) (`tls.cert.no-san`)
- [Certificate Not Yet Valid](/rules/tls.cert.not-yet-valid/) (`tls.cert.not-yet-valid`)
- [Certificate Chains to a P-256 CA Key Chrome Will Distrust](/rules/tls.cert.p256-ca/) (`tls.cert.p256-ca`)
- [Certificate Trusted by Some Platforms Only](/rules/tls.cert.platform-trust/) (`tls.cert.platform-trust`)
- [Precertificate Served](/rules/tls.cert.precertificate/) (`tls.cert.precertificate`)
- [Certificate Key Vulnerable to ROCA](/rules/tls.cert.roca/) (`tls.cert.roca`)
- [Certificate Signed With MD5 or MD2](/rules/tls.cert.signature-broken/) (`tls.cert.signature-broken`)
- [Certificate Signed With SHA-1](/rules/tls.cert.signature-weak/) (`tls.cert.signature-weak`)
- [Certificate Not Trusted](/rules/tls.cert.untrusted/) (`tls.cert.untrusted`)
- [Certificate Not Valid for TLS Server Use](/rules/tls.cert.usage/) (`tls.cert.usage`)
- [Certificate Validity Exceeds the CA/Browser Forum Limit](/rules/tls.cert.validity-too-long/) (`tls.cert.validity-too-long`)
- [Weak Certificate Key](/rules/tls.cert.weak-key/) (`tls.cert.weak-key`)
- [OCSP Stapling Not Supported](/rules/tls.ocsp.no-stapling/) (`tls.ocsp.no-stapling`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
