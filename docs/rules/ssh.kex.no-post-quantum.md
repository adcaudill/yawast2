---
layout: doc
title: "No Post-Quantum SSH Key Exchange"
permalink: /rules/ssh.kex.no-post-quantum/
section: reference
rule: ssh.kex.no-post-quantum
description: "The server offers no post-quantum key exchange (mlkem768x25519-sha256, sntrup761x25519-sha512), so sessions recorded today could be decrypted by a future quantum computer (\"harvest now, decrypt later\")."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>ssh.kex.no-post-quantum</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/327.html">CWE-327</a></p>

## What it means

The server offers no post-quantum key exchange (mlkem768x25519-sha256, sntrup761x25519-sha512), so sessions recorded today could be decrypted by a future quantum computer ("harvest now, decrypt later"). OpenSSH offers one by default from 9.0, and prefers ML-KEM from 10.0.

## How to fix it

Update the server, or add mlkem768x25519-sha256 to KexAlgorithms.

## How yawast finds it

The [`ssh.algorithms`](/checks/#ssh.algorithms) check (SSH algorithms): Reports weak key exchange, cipher, MAC, and host key signature algorithms in the server's offer, no post-quantum key exchange, and Terrapin (CVE-2023-48795). It runs at the passive level.

## References

- [CWE-327](https://cwe.mitre.org/data/definitions/327.html)

## Related findings

- [SSH CBC Mode Ciphers](/rules/ssh.cipher.cbc/) (`ssh.cipher.cbc`)
- [Broken or Obsolete SSH Ciphers](/rules/ssh.cipher.weak/) (`ssh.cipher.weak`)
- [SSH Host Key Signatures With SHA-1](/rules/ssh.hostkey-alg.sha1/) (`ssh.hostkey-alg.sha1`)
- [Weak SSH Key Exchange](/rules/ssh.kex.weak/) (`ssh.kex.weak`)
- [SSH SHA-1 MACs](/rules/ssh.mac.sha1/) (`ssh.mac.sha1`)
- [Weak SSH MACs](/rules/ssh.mac.weak/) (`ssh.mac.weak`)
- [SSH Terrapin Attack (CVE-2023-48795)](/rules/ssh.terrapin/) (`ssh.terrapin`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
