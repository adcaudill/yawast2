---
layout: doc
title: "Secure Renegotiation Not Supported"
permalink: /rules/tls.renegotiation.insecure/
section: reference
rule: tls.renegotiation.insecure
description: "The server does not support the renegotiation_info extension (RFC 5746), so a renegotiation can splice an attacker's traffic in front of the client's (CVE-2009-3555)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.renegotiation.insecure</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/295.html">CWE-295</a></p>

## What it means

The server does not support the renegotiation_info extension (RFC 5746), so a renegotiation can splice an attacker's traffic in front of the client's (CVE-2009-3555). It also marks a TLS stack that predates 2010.

## How to fix it

Update the TLS library.

## How yawast finds it

The [`tls.features`](/checks/#tls.features) check (TLS protocol features): Checks compression, renegotiation, extended master secret, fallback protection, heartbeat, NPN and ALPN, session resumption, and TLS 1.3 early data. It runs at the safe level.

## References

- [CWE-295](https://cwe.mitre.org/data/definitions/295.html)

## Related findings

- [TLS Compression Enabled](/rules/tls.compression/) (`tls.compression`)
- [TLS 1.3 Early Data (0-RTT) Accepted](/rules/tls.early-data/) (`tls.early-data`)
- [Extended Master Secret Not Supported](/rules/tls.ems.missing/) (`tls.ems.missing`)
- [TLS Heartbeat Extension Enabled](/rules/tls.heartbeat/) (`tls.heartbeat`)
- [Next Protocol Negotiation (NPN) Supported](/rules/tls.npn/) (`tls.npn`)
- [TLS_FALLBACK_SCSV Not Honored](/rules/tls.protocol.no-fallback-scsv/) (`tls.protocol.no-fallback-scsv`)
- [Client-Initiated Renegotiation Allowed](/rules/tls.renegotiation.client/) (`tls.renegotiation.client`)
- [RSA PKCS#1 v1.5 Signature in TLS 1.3 Handshake](/rules/tls.sigalg.tls13-pkcs1/) (`tls.sigalg.tls13-pkcs1`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
