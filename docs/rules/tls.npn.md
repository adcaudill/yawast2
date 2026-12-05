---
layout: doc
title: "Next Protocol Negotiation (NPN) Supported"
permalink: /rules/tls.npn/
section: reference
rule: tls.npn
description: "The server supports NPN, the draft predecessor of ALPN, which clients dropped around 2016."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.npn</code> <span class="badge sev-info">info</span></p>

## What it means

The server supports NPN, the draft predecessor of ALPN, which clients dropped around 2016. Some current stacks (BoringSSL among them) still answer it, so this is rarely a problem in itself: an unneeded extension, and on servers otherwise out of date, a sign of their age.

## How to fix it

Disable NPN where the server allows it; ALPN replaces it.

## How yawast finds it

The [`tls.features`](/checks/#tls.features) check (TLS protocol features): Checks compression, renegotiation, extended master secret, fallback protection, heartbeat, NPN and ALPN, session resumption, and TLS 1.3 early data. It runs at the safe level.

## Related findings

- [TLS Compression Enabled](/rules/tls.compression/) (`tls.compression`)
- [TLS 1.3 Early Data (0-RTT) Accepted](/rules/tls.early-data/) (`tls.early-data`)
- [Extended Master Secret Not Supported](/rules/tls.ems.missing/) (`tls.ems.missing`)
- [TLS Heartbeat Extension Enabled](/rules/tls.heartbeat/) (`tls.heartbeat`)
- [TLS_FALLBACK_SCSV Not Honored](/rules/tls.protocol.no-fallback-scsv/) (`tls.protocol.no-fallback-scsv`)
- [Client-Initiated Renegotiation Allowed](/rules/tls.renegotiation.client/) (`tls.renegotiation.client`)
- [Secure Renegotiation Not Supported](/rules/tls.renegotiation.insecure/) (`tls.renegotiation.insecure`)
- [RSA PKCS#1 v1.5 Signature in TLS 1.3 Handshake](/rules/tls.sigalg.tls13-pkcs1/) (`tls.sigalg.tls13-pkcs1`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
