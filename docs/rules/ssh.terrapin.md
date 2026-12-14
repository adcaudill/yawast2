---
layout: doc
title: "SSH Terrapin Attack (CVE-2023-48795)"
permalink: /rules/ssh.terrapin/
section: reference
rule: ssh.terrapin
description: "The server offers ChaCha20-Poly1305, or a CBC cipher with an encrypt-then-MAC MAC, without strict key exchange (kex-strict-s-v00@openssh.com)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>ssh.terrapin</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/354.html">CWE-354</a></p>

## What it means

The server offers ChaCha20-Poly1305, or a CBC cipher with an encrypt-then-MAC MAC, without strict key exchange (kex-strict-s-v00@openssh.com). An attacker on the network can then delete messages at the start of the encrypted session without being noticed, turning off protections such as keystroke timing obfuscation and, with some servers, more. It takes a client that also lacks strict key exchange.

## How to fix it

Update the server (OpenSSH 9.6 and other fixed releases add strict key exchange), or remove chacha20-poly1305@openssh.com and the -etm MACs with CBC ciphers.

## How yawast finds it

The [`ssh.algorithms`](/checks/#ssh.algorithms) check (SSH algorithms): Reports weak key exchange, cipher, MAC, and host key signature algorithms in the server's offer, no post-quantum key exchange, and Terrapin (CVE-2023-48795). It runs at the passive level.

## References

- [Terrapin Attack](https://terrapin-attack.com/)
- [CVE-2023-48795](https://nvd.nist.gov/vuln/detail/CVE-2023-48795)
- [CWE-354](https://cwe.mitre.org/data/definitions/354.html)

## Related findings

- [SSH CBC Mode Ciphers](/rules/ssh.cipher.cbc/) (`ssh.cipher.cbc`)
- [Broken or Obsolete SSH Ciphers](/rules/ssh.cipher.weak/) (`ssh.cipher.weak`)
- [SSH Host Key Signatures With SHA-1](/rules/ssh.hostkey-alg.sha1/) (`ssh.hostkey-alg.sha1`)
- [No Post-Quantum SSH Key Exchange](/rules/ssh.kex.no-post-quantum/) (`ssh.kex.no-post-quantum`)
- [Weak SSH Key Exchange](/rules/ssh.kex.weak/) (`ssh.kex.weak`)
- [SSH SHA-1 MACs](/rules/ssh.mac.sha1/) (`ssh.mac.sha1`)
- [Weak SSH MACs](/rules/ssh.mac.weak/) (`ssh.mac.weak`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
