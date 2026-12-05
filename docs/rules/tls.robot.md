---
layout: doc
title: "ROBOT (Bleichenbacher Oracle in RSA Key Exchange)"
permalink: /rules/tls.robot/
section: reference
rule: tls.robot
description: "The server reacts differently to RSA-encrypted premaster secrets depending on whether they are correctly formatted, which is a Bleichenbacher padding oracle (ROBOT)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.robot</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/203.html">CWE-203</a></p>

## What it means

The server reacts differently to RSA-encrypted premaster secrets depending on whether they are correctly formatted, which is a Bleichenbacher padding oracle (ROBOT). An attacker can use it to decrypt recorded RSA key exchange sessions, and to sign messages with the server's key. A strong oracle (one that checks only the PKCS#1 header) makes the attack fast.

## How to fix it

Disable RSA key exchange suites (TLS_RSA_*), and update the TLS stack or device.

## How yawast finds it

The [`tls.robot`](/checks/#tls.robot) check (ROBOT (Bleichenbacher oracle)): Compares the server's reactions to correctly and incorrectly formatted RSA premaster secrets, when RSA key exchange is enabled. It runs at the safe level.

## References

- [ROBOT](https://robotattack.org/)
- [CWE-203](https://cwe.mitre.org/data/definitions/203.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
