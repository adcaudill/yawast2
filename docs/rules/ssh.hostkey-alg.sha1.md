---
layout: doc
title: "SSH Host Key Signatures With SHA-1"
permalink: /rules/ssh.hostkey-alg.sha1/
section: reference
rule: ssh.hostkey-alg.sha1
description: "The server offers host key signatures with SHA-1: ssh-rsa (an RSA key signing with SHA-1; rsa-sha2-256 and rsa-sha2-512 use the same key with SHA-2) or ssh-dss."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>ssh.hostkey-alg.sha1</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/328.html">CWE-328</a></p>

## What it means

The server offers host key signatures with SHA-1: ssh-rsa (an RSA key signing with SHA-1; rsa-sha2-256 and rsa-sha2-512 use the same key with SHA-2) or ssh-dss. SHA-1 signatures can be forged with chosen- prefix collisions; OpenSSH turned ssh-rsa off by default in 8.8.

## How to fix it

Offer rsa-sha2-512, rsa-sha2-256, and ssh-ed25519 only (HostKeyAlgorithms in sshd_config), and remove DSA host keys.

## How yawast finds it

The [`ssh.algorithms`](/checks/#ssh.algorithms) check (SSH algorithms): Reports weak key exchange, cipher, MAC, and host key signature algorithms in the server's offer, no post-quantum key exchange, and Terrapin (CVE-2023-48795). It runs at the passive level.

## References

- [CWE-328](https://cwe.mitre.org/data/definitions/328.html)

## Related findings

- [SSH CBC Mode Ciphers](/rules/ssh.cipher.cbc/) (`ssh.cipher.cbc`)
- [Broken or Obsolete SSH Ciphers](/rules/ssh.cipher.weak/) (`ssh.cipher.weak`)
- [No Post-Quantum SSH Key Exchange](/rules/ssh.kex.no-post-quantum/) (`ssh.kex.no-post-quantum`)
- [Weak SSH Key Exchange](/rules/ssh.kex.weak/) (`ssh.kex.weak`)
- [SSH SHA-1 MACs](/rules/ssh.mac.sha1/) (`ssh.mac.sha1`)
- [Weak SSH MACs](/rules/ssh.mac.weak/) (`ssh.mac.weak`)
- [SSH Terrapin Attack (CVE-2023-48795)](/rules/ssh.terrapin/) (`ssh.terrapin`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
