---
layout: doc
title: "TLS Compression Enabled"
permalink: /rules/tls.compression/
section: reference
rule: tls.compression
description: "The server accepts DEFLATE compression at the TLS layer."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.compression</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

The server accepts DEFLATE compression at the TLS layer. Compressing secrets together with attacker-influenced data leaks them through the compressed length: the CRIME attack recovers cookies this way.

## How to fix it

Disable TLS compression (every current TLS library has it off or removed).

## How yawast finds it

The [`tls.features`](/checks/#tls.features) check (TLS protocol features): Checks compression, renegotiation, extended master secret, fallback protection, heartbeat, NPN and ALPN, session resumption, and TLS 1.3 early data. It runs at the safe level.

## References

- [CRIME (CVE-2012-4929)](https://nvd.nist.gov/vuln/detail/CVE-2012-4929)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

## Related findings

- [TLS 1.3 Early Data (0-RTT) Accepted](/rules/tls.early-data/) (`tls.early-data`)
- [Extended Master Secret Not Supported](/rules/tls.ems.missing/) (`tls.ems.missing`)
- [TLS Heartbeat Extension Enabled](/rules/tls.heartbeat/) (`tls.heartbeat`)
- [Next Protocol Negotiation (NPN) Supported](/rules/tls.npn/) (`tls.npn`)
- [TLS_FALLBACK_SCSV Not Honored](/rules/tls.protocol.no-fallback-scsv/) (`tls.protocol.no-fallback-scsv`)
- [Client-Initiated Renegotiation Allowed](/rules/tls.renegotiation.client/) (`tls.renegotiation.client`)
- [Secure Renegotiation Not Supported](/rules/tls.renegotiation.insecure/) (`tls.renegotiation.insecure`)
- [RSA PKCS#1 v1.5 Signature in TLS 1.3 Handshake](/rules/tls.sigalg.tls13-pkcs1/) (`tls.sigalg.tls13-pkcs1`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
