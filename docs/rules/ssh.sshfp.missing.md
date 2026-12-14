---
layout: doc
title: "No SSHFP Records"
permalink: /rules/ssh.sshfp.missing/
section: reference
rule: ssh.sshfp.missing
description: "The host publishes no SSHFP records (RFC 4255), so clients can't check its host key against DNS on first connection (VerifyHostKeyDNS): they ask the user, who usually accepts whatever key is shown."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>ssh.sshfp.missing</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/295.html">CWE-295</a></p>

## What it means

The host publishes no SSHFP records (RFC 4255), so clients can't check its host key against DNS on first connection (VerifyHostKeyDNS): they ask the user, who usually accepts whatever key is shown.

## How to fix it

Publish SSHFP records (ssh-keygen -r &lt;host&gt;) in a DNSSEC-signed zone.

## How yawast finds it

The [`ssh.sshfp`](/checks/#ssh.sshfp) check (SSHFP records): Looks up the host's SSHFP records and compares them with its host keys: none published, none matching, or published without DNSSEC. It runs at the passive level.

## References

- [CWE-295](https://cwe.mitre.org/data/definitions/295.html)

## Related findings

- [SSHFP Records Don't Match the Host Keys](/rules/ssh.sshfp.mismatch/) (`ssh.sshfp.mismatch`)
- [SSHFP Records Without DNSSEC](/rules/ssh.sshfp.unsigned/) (`ssh.sshfp.unsigned`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
