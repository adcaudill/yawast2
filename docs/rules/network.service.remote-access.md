---
layout: doc
title: "Remote Desktop Reachable From the Internet"
permalink: /rules/network.service.remote-access/
section: reference
rule: network.service.remote-access
description: "A remote desktop service answers from where the scan ran: Microsoft Remote Desktop (RDP) or VNC."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>network.service.remote-access</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/284.html">CWE-284</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/668.html">CWE-668</a></p>

## What it means

A remote desktop service answers from where the scan ran: Microsoft Remote Desktop (RDP) or VNC. They're the usual way into a network for password guessing and their own flaws (BlueKeep, among others), and access to them belongs behind a VPN or a bastion host.

## How to fix it

Deny the port at the firewall and reach the service through a VPN or a bastion host, with multi-factor authentication.

## How yawast finds it

The [`network.ports`](/checks/#network.ports) check (Open ports): Connects to the 999 most common TCP ports on each of the host's addresses, records the open ones, and reports cleartext administration, remote desktops, and databases among them, and databases that take anyone (no password, or the default one) (a port scan; off by default). It runs at the intrusive level, off by default (run it with `--enable network.ports`).

## References

- [CWE-284](https://cwe.mitre.org/data/definitions/284.html)
- [CWE-668](https://cwe.mitre.org/data/definitions/668.html)

## Related findings

- [Cleartext Administration or File Transfer Service](/rules/network.service.cleartext/) (`network.service.cleartext`)
- [Database Reachable From the Internet](/rules/network.service.database/) (`network.service.database`)
- [Database Open Without a Password](/rules/network.service.no-auth/) (`network.service.no-auth`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
