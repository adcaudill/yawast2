---
layout: doc
title: "SSH Sign-In Without Credentials"
permalink: /rules/ssh.auth.none/
section: reference
rule: ssh.auth.none
description: "The server let a user name of yawast's own in without a password, key, or answer: anyone who reaches it can sign in."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>ssh.auth.none</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/287.html">CWE-287</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/306.html">CWE-306</a></p>

## What it means

The server let a user name of yawast's own in without a password, key, or answer: anyone who reaches it can sign in. yawast closed the session at once and ran nothing.

## How to fix it

Require authentication for every user (no PermitEmptyPasswords, no "none" authentication), and find out who has used it.

## How yawast finds it

The [`ssh.auth`](/checks/#ssh.auth) check (SSH authentication methods): Learns the authentication methods the server offers (public key, password, keyboard-interactive) without sending a credential, and reports password sign-in and sign-in without any. It runs at the safe level.

## References

- [CWE-287](https://cwe.mitre.org/data/definitions/287.html)
- [CWE-306](https://cwe.mitre.org/data/definitions/306.html)

## Related findings

- [SSH Password Sign-In](/rules/ssh.auth.password/) (`ssh.auth.password`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
