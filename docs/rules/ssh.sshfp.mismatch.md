---
layout: doc
title: "SSHFP Records Don't Match the Host Keys"
permalink: /rules/ssh.sshfp.mismatch/
section: reference
rule: ssh.sshfp.mismatch
description: "The host's SSHFP records match none of the host keys the server shows: the keys changed without the records, or someone answering for the server shows other keys."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>ssh.sshfp.mismatch</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/295.html">CWE-295</a></p>

## What it means

The host's SSHFP records match none of the host keys the server shows: the keys changed without the records, or someone answering for the server shows other keys. Clients that check SSHFP warn, or refuse.

## How to fix it

Update the SSHFP records (ssh-keygen -r &lt;host&gt;) to the server's current keys.

## How yawast finds it

The [`ssh.sshfp`](/checks/#ssh.sshfp) check (SSHFP records): Looks up the host's SSHFP records and compares them with its host keys: none published, none matching, or published without DNSSEC. It runs at the passive level.

## References

- [CWE-295](https://cwe.mitre.org/data/definitions/295.html)

## Related findings

- [No SSHFP Records](/rules/ssh.sshfp.missing/) (`ssh.sshfp.missing`)
- [SSHFP Records Without DNSSEC](/rules/ssh.sshfp.unsigned/) (`ssh.sshfp.unsigned`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
