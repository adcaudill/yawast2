---
layout: doc
title: "SSHFP Records Without DNSSEC"
permalink: /rules/ssh.sshfp.unsigned/
section: reference
rule: ssh.sshfp.unsigned
description: "The host's SSHFP records match its keys, but the zone isn't signed with DNSSEC, so clients don't trust them (anyone able to answer DNS could forge them)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>ssh.sshfp.unsigned</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/295.html">CWE-295</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/350.html">CWE-350</a></p>

## What it means

The host's SSHFP records match its keys, but the zone isn't signed with DNSSEC, so clients don't trust them (anyone able to answer DNS could forge them).

## How to fix it

Sign the zone with DNSSEC.

## How yawast finds it

The [`ssh.sshfp`](/checks/#ssh.sshfp) check (SSHFP records): Looks up the host's SSHFP records and compares them with its host keys: none published, none matching, or published without DNSSEC. It runs at the passive level.

## References

- [CWE-295](https://cwe.mitre.org/data/definitions/295.html)
- [CWE-350](https://cwe.mitre.org/data/definitions/350.html)

## Related findings

- [SSHFP Records Don't Match the Host Keys](/rules/ssh.sshfp.mismatch/) (`ssh.sshfp.mismatch`)
- [No SSHFP Records](/rules/ssh.sshfp.missing/) (`ssh.sshfp.missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
