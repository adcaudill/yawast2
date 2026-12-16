---
layout: doc
title: "Another Service Accepts the Site's TLS Connections (ALPACA)"
permalink: /rules/tls.alpaca.cross-service/
section: reference
rule: tls.alpaca.cross-service
description: "An FTP or mail service on the site's host has a certificate browsers accept for the site's name, and completes a TLS handshake that offers only HTTP (ALPN http/1.1) instead of refusing it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.alpaca.cross-service</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/295.html">CWE-295</a></p>

## What it means

An FTP or mail service on the site's host has a certificate browsers accept for the site's name, and completes a TLS handshake that offers only HTTP (ALPN http/1.1) instead of refusing it. Those are the preconditions of ALPACA: a man in the middle can send a browser's connection for the site to that service, which, depending on how it answers, can be made to store or reflect content that the browser then treats as the site's (FTP servers most of all). It needs an attacker on the network path, and a service that misbehaves usefully.

## How to fix it

Don't give FTP or mail services a certificate valid for the website's name (use a separate name and certificate), or have them refuse handshakes for other application protocols (no_application_protocol) and server names they don't serve.

## How yawast finds it

The [`tls.alpaca-services`](/checks/#tls.alpaca-services) check (ALPACA across the host's services): Connects to the host's FTP and mail TLS ports and reports one whose certificate is valid for the site and which accepts a handshake for HTTP (the ALPACA cross-protocol attack's preconditions). It runs at the safe level.

## References

- [ALPACA attack](https://alpaca-attack.com/)
- [CWE-295](https://cwe.mitre.org/data/definitions/295.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
