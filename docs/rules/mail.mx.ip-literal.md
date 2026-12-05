---
layout: doc
title: "MX Record Names an IP Address"
permalink: /rules/mail.mx.ip-literal/
section: reference
rule: mail.mx.ip-literal
description: "An MX record names an IP address instead of a host name."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.mx.ip-literal</code> <span class="badge sev-low">low</span></p>

## What it means

An MX record names an IP address instead of a host name. MX records must name hosts; senders look the "name" up as a host and fail, so mail to this exchanger is not delivered.

## How to fix it

Give the server a host name with an A or AAAA record, and name that in the MX record.

## How yawast finds it

The [`mail.mx`](/checks/#mail.mx) check (MX records): Checks the mail domain's MX hosts: aliases, IP addresses, unresolvable or dangling hosts, private addresses, and null MX use. It runs at the passive level.

## Related findings

- [MX Host Is a CNAME](/rules/mail.mx.cname/) (`mail.mx.cname`)
- [MX Host's Domain Does Not Exist](/rules/mail.mx.dangling/) (`mail.mx.dangling`)
- [Null MX Published With Other MX Records](/rules/mail.mx.null-mixed/) (`mail.mx.null-mixed`)
- [MX Host Has a Private Address](/rules/mail.mx.private-address/) (`mail.mx.private-address`)
- [MX Host Does Not Resolve](/rules/mail.mx.unresolvable/) (`mail.mx.unresolvable`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
