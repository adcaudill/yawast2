---
layout: doc
title: "MX Host Has a Private Address"
permalink: /rules/mail.mx.private-address/
section: reference
rule: mail.mx.private-address
description: "An MX host resolves to a private, loopback, link-local, or other non-public address."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.mx.private-address</code> <span class="badge sev-medium">medium</span></p>

## What it means

An MX host resolves to a private, loopback, link-local, or other non-public address. Senders on the internet cannot reach it, and the record discloses internal addressing.

## How to fix it

Publish the server's public address, and use split DNS for internal names.

## How yawast finds it

The [`mail.mx`](/checks/#mail.mx) check (MX records): Checks the mail domain's MX hosts: aliases, IP addresses, unresolvable or dangling hosts, private addresses, and null MX use. It runs at the passive level.

## Related findings

- [MX Host Is a CNAME](/rules/mail.mx.cname/) (`mail.mx.cname`)
- [MX Host's Domain Does Not Exist](/rules/mail.mx.dangling/) (`mail.mx.dangling`)
- [MX Record Names an IP Address](/rules/mail.mx.ip-literal/) (`mail.mx.ip-literal`)
- [Null MX Published With Other MX Records](/rules/mail.mx.null-mixed/) (`mail.mx.null-mixed`)
- [MX Host Does Not Resolve](/rules/mail.mx.unresolvable/) (`mail.mx.unresolvable`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
