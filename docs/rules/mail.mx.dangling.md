---
layout: doc
title: "MX Host's Domain Does Not Exist"
permalink: /rules/mail.mx.dangling/
section: reference
rule: mail.mx.dangling
description: "An MX record names a host in a domain that does not exist."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.mx.dangling</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/672.html">CWE-672</a></p>

## What it means

An MX record names a host in a domain that does not exist. If that domain is unregistered, anyone can register it, publish the host, and receive the domain's mail, including password-reset messages.

## How to fix it

Remove the MX record, or correct it to a host the domain's owner controls.

## How yawast finds it

The [`mail.mx`](/checks/#mail.mx) check (MX records): Checks the mail domain's MX hosts: aliases, IP addresses, unresolvable or dangling hosts, private addresses, and null MX use. It runs at the passive level.

## References

- [CWE-672](https://cwe.mitre.org/data/definitions/672.html)

## Related findings

- [MX Host Is a CNAME](/rules/mail.mx.cname/) (`mail.mx.cname`)
- [MX Record Names an IP Address](/rules/mail.mx.ip-literal/) (`mail.mx.ip-literal`)
- [Null MX Published With Other MX Records](/rules/mail.mx.null-mixed/) (`mail.mx.null-mixed`)
- [MX Host Has a Private Address](/rules/mail.mx.private-address/) (`mail.mx.private-address`)
- [MX Host Does Not Resolve](/rules/mail.mx.unresolvable/) (`mail.mx.unresolvable`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
