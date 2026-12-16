---
layout: doc
title: "All Name Servers in One Subnet"
permalink: /rules/dns.ns.same-network/
section: reference
rule: dns.ns.same-network
description: "All of the domain's name servers have addresses in one IPv4 /24 (or one IPv6 /48): one outage, one routing problem, or one attack on that network takes the domain's name service down, however many servers it has."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>dns.ns.same-network</code> <span class="badge sev-low">low</span></p>

## What it means

All of the domain's name servers have addresses in one IPv4 /24 (or one IPv6 /48): one outage, one routing problem, or one attack on that network takes the domain's name service down, however many servers it has. RFC 2182 asks for name servers in separate networks.

## How to fix it

Run name servers in more than one network (another provider, or a secondary DNS service).

## How yawast finds it

The [`dns.ns`](/checks/#dns.ns) check (Name server redundancy): Checks that the domain has at least two name servers, and that they aren't all in one subnet. It runs at the passive level.

## Related findings

- [Only One Name Server](/rules/dns.ns.single/) (`dns.ns.single`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
