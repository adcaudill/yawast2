---
layout: doc
title: "SSH Host Key From Debian's Broken OpenSSL (CVE-2008-0166)"
permalink: /rules/ssh.hostkey.debian-weak/
section: reference
rule: ssh.hostkey.debian-weak
description: "An RSA host key is on Debian's list of the keys its broken OpenSSL made (2006-2008, with a few thousand possible keys): its private key is public, so anyone can impersonate the server."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>ssh.hostkey.debian-weak</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/338.html">CWE-338</a></p>

## What it means

An RSA host key is on Debian's list of the keys its broken OpenSSL made (2006-2008, with a few thousand possible keys): its private key is public, so anyone can impersonate the server.

## How to fix it

Generate a new host key, and remove this one.

## How yawast finds it

The [`ssh.hostkeys`](/checks/#ssh.hostkeys) check (SSH host keys): Fetches each of the server's host keys, records their fingerprints, and reports RSA keys under 2048 bits, DSA keys, ROCA keys, and Debian's weak keys. It runs at the safe level.

## References

- [CVE-2008-0166](https://nvd.nist.gov/vuln/detail/CVE-2008-0166)
- [CWE-338](https://cwe.mitre.org/data/definitions/338.html)

## Related findings

- [SSH Host Key Vulnerable to ROCA (CVE-2017-15361)](/rules/ssh.hostkey.roca/) (`ssh.hostkey.roca`)
- [Weak SSH Host Key](/rules/ssh.hostkey.weak/) (`ssh.hostkey.weak`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
