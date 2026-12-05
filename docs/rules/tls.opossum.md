---
layout: doc
title: "HTTP Upgrade to TLS Accepted (Opossum)"
permalink: /rules/tls.opossum/
section: reference
rule: tls.opossum
description: "The HTTP port accepted an RFC 2817 Upgrade: TLS request (101 Switching Protocols)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.opossum</code> <span class="badge sev-medium">medium</span></p>

## What it means

The HTTP port accepted an RFC 2817 Upgrade: TLS request (101 Switching Protocols). A man-in-the-middle can use such an in-band upgrade to desynchronize a client's TLS connection to the HTTPS port and serve it responses meant for other requests (Opossum, 2025).

## How to fix it

Disable RFC 2817 upgrades (for Apache, do not use SSLEngine optional).

## How yawast finds it

The [`tls.opossum`](/checks/#tls.opossum) check (Opossum (HTTP upgrade to TLS)): Sends an RFC 2817 Upgrade: TLS/1.0 request to the HTTP port (port 80 for HTTPS targets) and checks for 101 Switching Protocols. It runs at the safe level.

## References

- [Opossum](https://opossum-attack.com/)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
