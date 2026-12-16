---
layout: doc
title: "Only One Name Server"
permalink: /rules/dns.ns.single/
section: reference
rule: dns.ns.single
description: "The domain has a single authoritative name server."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>dns.ns.single</code> <span class="badge sev-medium">medium</span></p>

## What it means

The domain has a single authoritative name server. When it's down or unreachable, the domain's names stop resolving and everything under them (the site, mail, APIs) goes with it. RFC 1034 requires at least two, and RFC 2182 asks that they be in separate networks and places.

## How to fix it

Add at least one more name server, in another network, and list it in the domain's NS records at the parent zone.

## How yawast finds it

The [`dns.ns`](/checks/#dns.ns) check (Name server redundancy): Checks that the domain has at least two name servers, and that they aren't all in one subnet. It runs at the passive level.

## Related findings

- [All Name Servers in One Subnet](/rules/dns.ns.same-network/) (`dns.ns.same-network`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
