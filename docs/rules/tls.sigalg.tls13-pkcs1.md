---
layout: doc
title: "RSA PKCS#1 v1.5 Signature in TLS 1.3 Handshake"
permalink: /rules/tls.sigalg.tls13-pkcs1/
section: reference
rule: tls.sigalg.tls13-pkcs1
description: "Offered only RSA PKCS#1 v1.5 signature schemes, the server signed its TLS 1.3 handshake with one, which RFC 8446 forbids (§4.2.3): TLS 1.3 handshakes must use RSA-PSS, so a TLS 1.3 handshake signature cannot serve as a Bleichenbacher-style oracle."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.sigalg.tls13-pkcs1</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/327.html">CWE-327</a></p>

## What it means

Offered only RSA PKCS#1 v1.5 signature schemes, the server signed its TLS 1.3 handshake with one, which RFC 8446 forbids (§4.2.3): TLS 1.3 handshakes must use RSA-PSS, so a TLS 1.3 handshake signature cannot serve as a Bleichenbacher-style oracle.

## How to fix it

Update the TLS library.

## How yawast finds it

The [`tls.features`](/checks/#tls.features) check (TLS protocol features): Checks compression, renegotiation, extended master secret, fallback protection, heartbeat, NPN and ALPN, session resumption, and TLS 1.3 early data. It runs at the safe level.

## References

- [CWE-327](https://cwe.mitre.org/data/definitions/327.html)

## Related findings

- [TLS Compression Enabled](/rules/tls.compression/) (`tls.compression`)
- [TLS 1.3 Early Data (0-RTT) Accepted](/rules/tls.early-data/) (`tls.early-data`)
- [Extended Master Secret Not Supported](/rules/tls.ems.missing/) (`tls.ems.missing`)
- [TLS Heartbeat Extension Enabled](/rules/tls.heartbeat/) (`tls.heartbeat`)
- [Next Protocol Negotiation (NPN) Supported](/rules/tls.npn/) (`tls.npn`)
- [TLS_FALLBACK_SCSV Not Honored](/rules/tls.protocol.no-fallback-scsv/) (`tls.protocol.no-fallback-scsv`)
- [Client-Initiated Renegotiation Allowed](/rules/tls.renegotiation.client/) (`tls.renegotiation.client`)
- [Secure Renegotiation Not Supported](/rules/tls.renegotiation.insecure/) (`tls.renegotiation.insecure`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
