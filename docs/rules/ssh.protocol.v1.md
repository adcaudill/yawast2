---
layout: doc
title: "SSH Protocol 1 Supported"
permalink: /rules/ssh.protocol.v1/
section: reference
rule: ssh.protocol.v1
description: "The server takes SSH protocol 1 (its identification says 1.5, or 1.99 for both 1 and 2)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>ssh.protocol.v1</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/327.html">CWE-327</a></p>

## What it means

The server takes SSH protocol 1 (its identification says 1.5, or 1.99 for both 1 and 2). Protocol 1 has known design flaws: CRC-32 integrity that attackers can forge (CRC-32 compensation attacks), session hijacking, and weak ciphers. Every current client and server dropped it.

## How to fix it

Turn protocol 1 off (OpenSSH removed it in 7.4), or replace the server.

## How yawast finds it

The [`ssh.server`](/checks/#ssh.server) check (SSH server): Reads the server's identification (software, version, protocol) and its key exchange offer. It runs at the safe level.

## References

- [CWE-327](https://cwe.mitre.org/data/definitions/327.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
