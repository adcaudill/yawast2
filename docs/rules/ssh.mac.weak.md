---
layout: doc
title: "Weak SSH MACs"
permalink: /rules/ssh.mac.weak/
section: reference
rule: ssh.mac.weak
description: "The server offers MACs that are weak: MD5, truncated 96-bit, 32-bit UMAC, or none."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>ssh.mac.weak</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/328.html">CWE-328</a></p>

## What it means

The server offers MACs that are weak: MD5, truncated 96-bit, 32-bit UMAC, or none. The evidence lists them.

## How to fix it

Offer only hmac-sha2-256-etm@openssh.com, hmac-sha2-512-etm@openssh.com, and umac-128-etm@openssh.com (MACs in sshd_config).

## How yawast finds it

The [`ssh.algorithms`](/checks/#ssh.algorithms) check (SSH algorithms): Reports weak key exchange, cipher, MAC, and host key signature algorithms in the server's offer, no post-quantum key exchange, and Terrapin (CVE-2023-48795). It runs at the passive level.

## References

- [CWE-328](https://cwe.mitre.org/data/definitions/328.html)

## Related findings

- [SSH CBC Mode Ciphers](/rules/ssh.cipher.cbc/) (`ssh.cipher.cbc`)
- [Broken or Obsolete SSH Ciphers](/rules/ssh.cipher.weak/) (`ssh.cipher.weak`)
- [SSH Host Key Signatures With SHA-1](/rules/ssh.hostkey-alg.sha1/) (`ssh.hostkey-alg.sha1`)
- [No Post-Quantum SSH Key Exchange](/rules/ssh.kex.no-post-quantum/) (`ssh.kex.no-post-quantum`)
- [Weak SSH Key Exchange](/rules/ssh.kex.weak/) (`ssh.kex.weak`)
- [SSH SHA-1 MACs](/rules/ssh.mac.sha1/) (`ssh.mac.sha1`)
- [SSH Terrapin Attack (CVE-2023-48795)](/rules/ssh.terrapin/) (`ssh.terrapin`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
