---
layout: doc
title: "Cleartext Administration or File Transfer Service"
permalink: /rules/network.service.cleartext/
section: reference
rule: network.service.cleartext
description: "A service that sends credentials and data in cleartext answers from where the scan ran: telnet, FTP, rlogin, or rsh."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>network.service.cleartext</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/319.html">CWE-319</a></p>

## What it means

A service that sends credentials and data in cleartext answers from where the scan ran: telnet, FTP, rlogin, or rsh. Anyone on the path between an administrator and the server reads the password.

## How to fix it

Turn the service off, and use SSH (or SFTP) instead.

## How yawast finds it

The [`network.ports`](/checks/#network.ports) check (Open ports): Connects to the 999 most common TCP ports on each of the host's addresses, records the open ones, and reports cleartext administration, remote desktops, and databases among them, and databases that take anyone (no password, or the default one) (a port scan; off by default). It runs at the intrusive level, off by default (run it with `--enable network.ports`).

## References

- [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

## Related findings

- [Database Reachable From the Internet](/rules/network.service.database/) (`network.service.database`)
- [Database Open Without a Password](/rules/network.service.no-auth/) (`network.service.no-auth`)
- [Remote Desktop Reachable From the Internet](/rules/network.service.remote-access/) (`network.service.remote-access`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
