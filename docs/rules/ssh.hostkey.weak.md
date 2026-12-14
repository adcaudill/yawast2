---
layout: doc
title: "Weak SSH Host Key"
permalink: /rules/ssh.hostkey.weak/
section: reference
rule: ssh.hostkey.weak
description: "A host key is weak: an RSA key under 2048 bits, or a DSA key (1024 bits, signing with SHA-1, removed from OpenSSH)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>ssh.hostkey.weak</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/326.html">CWE-326</a></p>

## What it means

A host key is weak: an RSA key under 2048 bits, or a DSA key (1024 bits, signing with SHA-1, removed from OpenSSH). A weak host key can be factored or its signatures forged, letting an attacker impersonate the server. The evidence names the key and its fingerprint.

## How to fix it

Generate a new host key (ssh-keygen -t ed25519, or RSA of 3072 bits or more), and remove the weak one.

## How yawast finds it

The [`ssh.hostkeys`](/checks/#ssh.hostkeys) check (SSH host keys): Fetches each of the server's host keys, records their fingerprints, and reports RSA keys under 2048 bits, DSA keys, ROCA keys, and Debian's weak keys. It runs at the safe level.

## References

- [CWE-326](https://cwe.mitre.org/data/definitions/326.html)

## Related findings

- [SSH Host Key From Debian's Broken OpenSSL (CVE-2008-0166)](/rules/ssh.hostkey.debian-weak/) (`ssh.hostkey.debian-weak`)
- [SSH Host Key Vulnerable to ROCA (CVE-2017-15361)](/rules/ssh.hostkey.roca/) (`ssh.hostkey.roca`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
