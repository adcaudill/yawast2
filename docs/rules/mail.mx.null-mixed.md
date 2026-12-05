---
layout: doc
title: "Null MX Published With Other MX Records"
permalink: /rules/mail.mx.null-mixed/
section: reference
rule: mail.mx.null-mixed
description: "The domain publishes a null MX record (\"."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.mx.null-mixed</code> <span class="badge sev-low">low</span></p>

## What it means

The domain publishes a null MX record (". " with preference 0, meaning it accepts no mail) together with other MX records. RFC 7505 requires the null MX to be the only one; senders may treat the domain either way.

## How to fix it

Keep the null MX alone if the domain accepts no mail; otherwise remove it.

## How yawast finds it

The [`mail.mx`](/checks/#mail.mx) check (MX records): Checks the mail domain's MX hosts: aliases, IP addresses, unresolvable or dangling hosts, private addresses, and null MX use. It runs at the passive level.

## References

- [RFC 7505](https://www.rfc-editor.org/rfc/rfc7505)

## Related findings

- [MX Host Is a CNAME](/rules/mail.mx.cname/) (`mail.mx.cname`)
- [MX Host's Domain Does Not Exist](/rules/mail.mx.dangling/) (`mail.mx.dangling`)
- [MX Record Names an IP Address](/rules/mail.mx.ip-literal/) (`mail.mx.ip-literal`)
- [MX Host Has a Private Address](/rules/mail.mx.private-address/) (`mail.mx.private-address`)
- [MX Host Does Not Resolve](/rules/mail.mx.unresolvable/) (`mail.mx.unresolvable`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
