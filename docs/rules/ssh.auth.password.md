---
layout: doc
title: "SSH Password Sign-In"
permalink: /rules/ssh.auth.password/
section: reference
rule: ssh.auth.password
description: "The server lets users sign in with a password (or keyboard-interactive answers that aren't only a one-time code), so passwords can be guessed against it from wherever it's reachable, and leaked ones tried."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>ssh.auth.password</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/307.html">CWE-307</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/308.html">CWE-308</a></p>

## What it means

The server lets users sign in with a password (or keyboard-interactive answers that aren't only a one-time code), so passwords can be guessed against it from wherever it's reachable, and leaked ones tried. yawast sent no password: it only saw the server ask for one.

## How to fix it

Allow only public keys (PasswordAuthentication no, KbdInteractiveAuthentication no), or require a second factor, and limit who can reach the port.

## How yawast finds it

The [`ssh.auth`](/checks/#ssh.auth) check (SSH authentication methods): Learns the authentication methods the server offers (public key, password, keyboard-interactive) without sending a credential, and reports password sign-in and sign-in without any. It runs at the safe level.

## References

- [CWE-307](https://cwe.mitre.org/data/definitions/307.html)
- [CWE-308](https://cwe.mitre.org/data/definitions/308.html)

## Related findings

- [SSH Sign-In Without Credentials](/rules/ssh.auth.none/) (`ssh.auth.none`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
