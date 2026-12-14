---
layout: doc
title: "Weak SSH Key Exchange"
permalink: /rules/ssh.kex.weak/
section: reference
rule: ssh.kex.weak
description: "The server offers key exchange with SHA-1 (diffie-hellman-group14-sha1, diffie-hellman-group-exchange-sha1) or a 1024-bit group (diffie-hellman-group1-sha1, which the Logjam research showed within a nation-state's reach to break)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>ssh.kex.weak</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/327.html">CWE-327</a></p>

## What it means

The server offers key exchange with SHA-1 (diffie-hellman-group14-sha1, diffie-hellman-group-exchange-sha1) or a 1024-bit group (diffie-hellman-group1-sha1, which the Logjam research showed within a nation-state's reach to break). A client that also offers them can be negotiated into a weaker exchange than either supports. The evidence lists them.

## How to fix it

Offer only curve25519-sha256, mlkem768x25519-sha256 (or sntrup761x25519-sha512), and diffie-hellman-group16/18-sha512 (KexAlgorithms in sshd_config).

## How yawast finds it

The [`ssh.algorithms`](/checks/#ssh.algorithms) check (SSH algorithms): Reports weak key exchange, cipher, MAC, and host key signature algorithms in the server's offer, no post-quantum key exchange, and Terrapin (CVE-2023-48795). It runs at the passive level.

## References

- [CWE-327](https://cwe.mitre.org/data/definitions/327.html)

## Related findings

- [SSH CBC Mode Ciphers](/rules/ssh.cipher.cbc/) (`ssh.cipher.cbc`)
- [Broken or Obsolete SSH Ciphers](/rules/ssh.cipher.weak/) (`ssh.cipher.weak`)
- [SSH Host Key Signatures With SHA-1](/rules/ssh.hostkey-alg.sha1/) (`ssh.hostkey-alg.sha1`)
- [No Post-Quantum SSH Key Exchange](/rules/ssh.kex.no-post-quantum/) (`ssh.kex.no-post-quantum`)
- [SSH SHA-1 MACs](/rules/ssh.mac.sha1/) (`ssh.mac.sha1`)
- [Weak SSH MACs](/rules/ssh.mac.weak/) (`ssh.mac.weak`)
- [SSH Terrapin Attack (CVE-2023-48795)](/rules/ssh.terrapin/) (`ssh.terrapin`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
