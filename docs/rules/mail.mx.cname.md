---
layout: doc
title: "MX Host Is a CNAME"
permalink: /rules/mail.mx.cname/
section: reference
rule: mail.mx.cname
description: "An MX record names a host that is an alias (CNAME)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.mx.cname</code> <span class="badge sev-low">low</span></p>

## What it means

An MX record names a host that is an alias (CNAME). RFC 2181 and RFC 5321 require MX records to name a host with addresses; some sending servers refuse or mishandle aliases, so mail may be delayed or lost.

## How to fix it

Point the MX record at the canonical host name the alias resolves to.

## How yawast finds it

The [`mail.mx`](/checks/#mail.mx) check (MX records): Checks the mail domain's MX hosts: aliases, IP addresses, unresolvable or dangling hosts, private addresses, and null MX use. It runs at the passive level.

## References

- [RFC 2181 section 10.3](https://www.rfc-editor.org/rfc/rfc2181#section-10.3)

## Related findings

- [MX Host's Domain Does Not Exist](/rules/mail.mx.dangling/) (`mail.mx.dangling`)
- [MX Record Names an IP Address](/rules/mail.mx.ip-literal/) (`mail.mx.ip-literal`)
- [Null MX Published With Other MX Records](/rules/mail.mx.null-mixed/) (`mail.mx.null-mixed`)
- [MX Host Has a Private Address](/rules/mail.mx.private-address/) (`mail.mx.private-address`)
- [MX Host Does Not Resolve](/rules/mail.mx.unresolvable/) (`mail.mx.unresolvable`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
