---
layout: doc
title: "CBC Padding Oracle"
permalink: /rules/tls.cbc.padding-oracle/
section: reference
rule: tls.cbc.padding-oracle
description: "The server reacted differently to malformed CBC records that should all fail the same way (bad_record_mac): with a bad MAC, bad padding, or padding that leaves no room for a MAC."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.cbc.padding-oracle</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/203.html">CWE-203</a></p>

## What it means

The server reacted differently to malformed CBC records that should all fail the same way (bad_record_mac): with a bad MAC, bad padding, or padding that leaves no room for a MAC. The difference tells an attacker whether padding was valid, which is enough to decrypt secrets such as cookies (GOLDENDOODLE, Zombie POODLE, Sleeping POODLE, OpenSSL CVE-2016-2107 and CVE-2019-1559, and similar).

## How to fix it

Update the TLS stack or device; disabling CBC suites also removes the exposure.

## How yawast finds it

The [`tls.padding-oracle`](/checks/#tls.padding-oracle) check (CBC padding oracles): Sends malformed CBC records (bad MAC, bad padding, padding without room for a MAC) and compares the server's reactions. It runs at the safe level.

## References

- [Padding oracle attacks on TLS (Tripwire padcheck)](https://github.com/Tripwire/padcheck)
- [CWE-203](https://cwe.mitre.org/data/definitions/203.html)

## Related findings

- [POODLE-TLS (CBC Padding Not Checked)](/rules/tls.cbc.poodle-tls/) (`tls.cbc.poodle-tls`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
