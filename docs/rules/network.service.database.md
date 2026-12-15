---
layout: doc
title: "Database Reachable From the Internet"
permalink: /rules/network.service.database/
section: reference
rule: network.service.database
description: "A database server's port answers from where the scan ran: MySQL or MariaDB, PostgreSQL, SQL Server, Oracle, MongoDB, Redis, Elasticsearch, CouchDB, Cassandra, or Memcached."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>network.service.database</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/284.html">CWE-284</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/668.html">CWE-668</a></p>

## What it means

A database server's port answers from where the scan ran: MySQL or MariaDB, PostgreSQL, SQL Server, Oracle, MongoDB, Redis, Elasticsearch, CouchDB, Cassandra, or Memcached. Anyone who can reach it can try its credentials (or, for Redis, Memcached, and older MongoDB and Elasticsearch defaults, none), and attack its known flaws. The evidence names the service and port.

## How to fix it

Let only the application servers that need the database reach it: bind it to a private address, and deny its port at the firewall.

## How yawast finds it

The [`network.ports`](/checks/#network.ports) check (Open ports): Connects to the 999 most common TCP ports on each of the host's addresses, records the open ones, and reports cleartext administration, remote desktops, and databases among them, and databases that take anyone (no password, or the default one) (a port scan; off by default). It runs at the intrusive level, off by default (run it with `--enable network.ports`).

## References

- [CWE-284](https://cwe.mitre.org/data/definitions/284.html)
- [CWE-668](https://cwe.mitre.org/data/definitions/668.html)

## Related findings

- [Cleartext Administration or File Transfer Service](/rules/network.service.cleartext/) (`network.service.cleartext`)
- [Database Open Without a Password](/rules/network.service.no-auth/) (`network.service.no-auth`)
- [Remote Desktop Reachable From the Internet](/rules/network.service.remote-access/) (`network.service.remote-access`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
