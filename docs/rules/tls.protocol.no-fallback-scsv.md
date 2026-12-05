---
layout: doc
title: "TLS_FALLBACK_SCSV Not Honored"
permalink: /rules/tls.protocol.no-fallback-scsv/
section: reference
rule: tls.protocol.no-fallback-scsv
description: "The server accepted a ClientHello signaling a fallback (RFC 7507) to a version below its newest, instead of refusing it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.protocol.no-fallback-scsv</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/757.html">CWE-757</a></p>

## What it means

The server accepted a ClientHello signaling a fallback (RFC 7507) to a version below its newest, instead of refusing it. Clients that retry with older versions after a failure can then be pushed down to them.

## How to fix it

Update the TLS library, or disable the older versions.

## How yawast finds it

The [`tls.features`](/checks/#tls.features) check (TLS protocol features): Checks compression, renegotiation, extended master secret, fallback protection, heartbeat, NPN and ALPN, session resumption, and TLS 1.3 early data. It runs at the safe level.

## References

- [CWE-757](https://cwe.mitre.org/data/definitions/757.html)

## Related findings

- [TLS Compression Enabled](/rules/tls.compression/) (`tls.compression`)
- [TLS 1.3 Early Data (0-RTT) Accepted](/rules/tls.early-data/) (`tls.early-data`)
- [Extended Master Secret Not Supported](/rules/tls.ems.missing/) (`tls.ems.missing`)
- [TLS Heartbeat Extension Enabled](/rules/tls.heartbeat/) (`tls.heartbeat`)
- [Next Protocol Negotiation (NPN) Supported](/rules/tls.npn/) (`tls.npn`)
- [Client-Initiated Renegotiation Allowed](/rules/tls.renegotiation.client/) (`tls.renegotiation.client`)
- [Secure Renegotiation Not Supported](/rules/tls.renegotiation.insecure/) (`tls.renegotiation.insecure`)
- [RSA PKCS#1 v1.5 Signature in TLS 1.3 Handshake](/rules/tls.sigalg.tls13-pkcs1/) (`tls.sigalg.tls13-pkcs1`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
