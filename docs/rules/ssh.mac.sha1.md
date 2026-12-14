---
layout: doc
title: "SSH SHA-1 MACs"
permalink: /rules/ssh.mac.sha1/
section: reference
rule: ssh.mac.sha1
description: "The server offers HMAC-SHA1."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>ssh.mac.sha1</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/328.html">CWE-328</a></p>

## What it means

The server offers HMAC-SHA1. HMAC-SHA1 isn't broken as a MAC, but it's deprecated, and modern configurations offer only SHA-2 MACs.

## How to fix it

Remove hmac-sha1 and hmac-sha1-etm@openssh.com from MACs in sshd_config.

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
- [Weak SSH MACs](/rules/ssh.mac.weak/) (`ssh.mac.weak`)
- [SSH Terrapin Attack (CVE-2023-48795)](/rules/ssh.terrapin/) (`ssh.terrapin`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
