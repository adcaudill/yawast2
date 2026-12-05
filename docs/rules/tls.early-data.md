---
layout: doc
title: "TLS 1.3 Early Data (0-RTT) Accepted"
permalink: /rules/tls.early-data/
section: reference
rule: tls.early-data
description: "The server accepts early data when resuming a TLS 1.3 session."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.early-data</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/294.html">CWE-294</a></p>

## What it means

The server accepts early data when resuming a TLS 1.3 session. Early data can be replayed by an attacker, so it is safe only for requests the application treats as idempotent, or when the application rejects replays (for example with HTTP's Early-Data header and 425 Too Early).

## How to fix it

Disable 0-RTT, or make sure the application handles replayed early data.

## How yawast finds it

The [`tls.features`](/checks/#tls.features) check (TLS protocol features): Checks compression, renegotiation, extended master secret, fallback protection, heartbeat, NPN and ALPN, session resumption, and TLS 1.3 early data. It runs at the safe level.

## References

- [CWE-294](https://cwe.mitre.org/data/definitions/294.html)

## Related findings

- [TLS Compression Enabled](/rules/tls.compression/) (`tls.compression`)
- [Extended Master Secret Not Supported](/rules/tls.ems.missing/) (`tls.ems.missing`)
- [TLS Heartbeat Extension Enabled](/rules/tls.heartbeat/) (`tls.heartbeat`)
- [Next Protocol Negotiation (NPN) Supported](/rules/tls.npn/) (`tls.npn`)
- [TLS_FALLBACK_SCSV Not Honored](/rules/tls.protocol.no-fallback-scsv/) (`tls.protocol.no-fallback-scsv`)
- [Client-Initiated Renegotiation Allowed](/rules/tls.renegotiation.client/) (`tls.renegotiation.client`)
- [Secure Renegotiation Not Supported](/rules/tls.renegotiation.insecure/) (`tls.renegotiation.insecure`)
- [RSA PKCS#1 v1.5 Signature in TLS 1.3 Handshake](/rules/tls.sigalg.tls13-pkcs1/) (`tls.sigalg.tls13-pkcs1`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
