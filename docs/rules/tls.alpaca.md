---
layout: doc
title: "No Strict ALPN or SNI (ALPACA)"
permalink: /rules/tls.alpaca/
section: reference
rule: tls.alpaca
description: "The server accepted a ClientHello for an unknown application protocol (ALPN) and an unknown server name (SNI)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.alpaca</code> <span class="badge sev-info">info</span></p>

## What it means

The server accepted a ClientHello for an unknown application protocol (ALPN) and an unknown server name (SNI). Strict checking of either prevents ALPACA, where a man-in-the-middle redirects a browser's TLS connection to another service (FTP, mail) that shares this certificate. Most web servers accept both, so this is informational: the risk depends on other services sharing the certificate.

## How to fix it

Reject unknown ALPN protocols (no_application_protocol) or unknown server names, and avoid sharing certificates between web and other services.

## How yawast finds it

The [`tls.alpaca`](/checks/#tls.alpaca) check (ALPACA (cross-protocol) protection): Offers an unknown ALPN protocol and an unknown server name, which a strict server rejects. It runs at the safe level.

## References

- [ALPACA](https://alpaca-attack.com/)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
