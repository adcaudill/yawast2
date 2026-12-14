---
layout: doc
title: "SSH Host Key Vulnerable to ROCA (CVE-2017-15361)"
permalink: /rules/ssh.hostkey.roca/
section: reference
rule: ssh.hostkey.roca
description: "An RSA host key has the structure of keys made by Infineon's flawed library (ROCA): its private key can be computed from the public key, so anyone can impersonate the server."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>ssh.hostkey.roca</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/326.html">CWE-326</a></p>

## What it means

An RSA host key has the structure of keys made by Infineon's flawed library (ROCA): its private key can be computed from the public key, so anyone can impersonate the server.

## How to fix it

Generate a new host key with software not affected (ssh-keygen), and remove this one.

## How yawast finds it

The [`ssh.hostkeys`](/checks/#ssh.hostkeys) check (SSH host keys): Fetches each of the server's host keys, records their fingerprints, and reports RSA keys under 2048 bits, DSA keys, ROCA keys, and Debian's weak keys. It runs at the safe level.

## References

- [CVE-2017-15361](https://nvd.nist.gov/vuln/detail/CVE-2017-15361)
- [CWE-326](https://cwe.mitre.org/data/definitions/326.html)

## Related findings

- [SSH Host Key From Debian's Broken OpenSSL (CVE-2008-0166)](/rules/ssh.hostkey.debian-weak/) (`ssh.hostkey.debian-weak`)
- [Weak SSH Host Key](/rules/ssh.hostkey.weak/) (`ssh.hostkey.weak`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
