---
layout: doc
title: "SSH CBC Mode Ciphers"
permalink: /rules/ssh.cipher.cbc/
section: reference
rule: ssh.cipher.cbc
description: "The server offers CBC mode ciphers (aes128-cbc and others), which have had plaintext recovery attacks in SSH (CVE-2008-5161), and with an encrypt-then-MAC MAC are open to Terrapin."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>ssh.cipher.cbc</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/327.html">CWE-327</a></p>

## What it means

The server offers CBC mode ciphers (aes128-cbc and others), which have had plaintext recovery attacks in SSH (CVE-2008-5161), and with an encrypt-then-MAC MAC are open to Terrapin. Every client supports CTR and GCM modes.

## How to fix it

Remove the -cbc ciphers from Ciphers in sshd_config.

## How yawast finds it

The [`ssh.algorithms`](/checks/#ssh.algorithms) check (SSH algorithms): Reports weak key exchange, cipher, MAC, and host key signature algorithms in the server's offer, no post-quantum key exchange, and Terrapin (CVE-2023-48795). It runs at the passive level.

## References

- [CWE-327](https://cwe.mitre.org/data/definitions/327.html)

## Related findings

- [Broken or Obsolete SSH Ciphers](/rules/ssh.cipher.weak/) (`ssh.cipher.weak`)
- [SSH Host Key Signatures With SHA-1](/rules/ssh.hostkey-alg.sha1/) (`ssh.hostkey-alg.sha1`)
- [No Post-Quantum SSH Key Exchange](/rules/ssh.kex.no-post-quantum/) (`ssh.kex.no-post-quantum`)
- [Weak SSH Key Exchange](/rules/ssh.kex.weak/) (`ssh.kex.weak`)
- [SSH SHA-1 MACs](/rules/ssh.mac.sha1/) (`ssh.mac.sha1`)
- [Weak SSH MACs](/rules/ssh.mac.weak/) (`ssh.mac.weak`)
- [SSH Terrapin Attack (CVE-2023-48795)](/rules/ssh.terrapin/) (`ssh.terrapin`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
