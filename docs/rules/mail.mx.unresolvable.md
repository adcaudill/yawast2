---
layout: doc
title: "MX Host Does Not Resolve"
permalink: /rules/mail.mx.unresolvable/
section: reference
rule: mail.mx.unresolvable
description: "An MX host has no IPv4 or IPv6 address, so mail routed to it cannot be delivered: senders try the other exchangers, or queue and bounce the mail if there are none."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.mx.unresolvable</code> <span class="badge sev-medium">medium</span></p>

## What it means

An MX host has no IPv4 or IPv6 address, so mail routed to it cannot be delivered: senders try the other exchangers, or queue and bounce the mail if there are none.

## How to fix it

Remove the MX record, or give the host addresses.

## How yawast finds it

The [`mail.mx`](/checks/#mail.mx) check (MX records): Checks the mail domain's MX hosts: aliases, IP addresses, unresolvable or dangling hosts, private addresses, and null MX use. It runs at the passive level.

## Related findings

- [MX Host Is a CNAME](/rules/mail.mx.cname/) (`mail.mx.cname`)
- [MX Host's Domain Does Not Exist](/rules/mail.mx.dangling/) (`mail.mx.dangling`)
- [MX Record Names an IP Address](/rules/mail.mx.ip-literal/) (`mail.mx.ip-literal`)
- [Null MX Published With Other MX Records](/rules/mail.mx.null-mixed/) (`mail.mx.null-mixed`)
- [MX Host Has a Private Address](/rules/mail.mx.private-address/) (`mail.mx.private-address`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
