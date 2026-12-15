---
layout: doc
title: "Current Clients Can't Connect"
permalink: /rules/tls.client.cannot-connect/
section: reference
rule: tls.client.cannot-connect
description: "Simulated from the server's protocols, cipher suites, and groups, one or more current clients (browsers, Apple's platforms, Java, OpenSSL, Python, Node.js, or Go, as their ClientHellos were captured) share no protocol, suite, or group with the server, so their users can't connect."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.client.cannot-connect</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1188.html">CWE-1188</a></p>

## What it means

Simulated from the server's protocols, cipher suites, and groups, one or more current clients (browsers, Apple's platforms, Java, OpenSSL, Python, Node.js, or Go, as their ClientHellos were captured) share no protocol, suite, or group with the server, so their users can't connect. Often a configuration tightened past what clients support (TLS 1.3 alone with suites or groups they don't offer), or left too old (no TLS 1.2). The tls.clients observation lists every client's result.

## How to fix it

Offer TLS 1.2 and 1.3 with Mozilla's intermediate suites and the common groups (X25519, P-256, P-384), unless the clients that can't connect are known not to matter.

## How yawast finds it

The [`tls.clients`](/checks/#tls.clients) check (TLS client simulation): Works out, from the enumeration (nothing sent), the protocol, suite, and group each of a set of real clients would negotiate (their ClientHellos captured from the clients), and reports current clients that can't connect. It runs at the passive level.

## References

- [Mozilla Server Side TLS](https://wiki.mozilla.org/Security/Server_Side_TLS)
- [CWE-1188](https://cwe.mitre.org/data/definitions/1188.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
