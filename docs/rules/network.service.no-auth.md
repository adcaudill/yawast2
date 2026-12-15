---
layout: doc
title: "Database Open Without a Password"
permalink: /rules/network.service.no-auth/
section: reference
rule: network.service.no-auth
description: "A database whose port answers from where the scan ran took a client with no credentials, or with its documented default: Redis answering PING without AUTH, Memcached answering a command, Elasticsearch or CouchDB answering their HTTP API, MySQL signing in root with an empty password, or PostgreSQL signing in postgres with no password (trust) or the password postgres."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>network.service.no-auth</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/306.html">CWE-306</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/1392.html">CWE-1392</a></p>

## What it means

A database whose port answers from where the scan ran took a client with no credentials, or with its documented default: Redis answering PING without AUTH, Memcached answering a command, Elasticsearch or CouchDB answering their HTTP API, MySQL signing in root with an empty password, or PostgreSQL signing in postgres with no password (trust) or the password postgres. Anyone who reaches it can read and change its data, and on several of these run commands on the server. The scan read only the server's version or status.

## How to fix it

Require authentication with a strong, unique password (Redis's requirepass or ACLs; MySQL and PostgreSQL accounts with passwords and no trust rules for remote hosts; Elasticsearch security; a CouchDB admin), and keep the port off the internet: bind it to a private address and deny it at the firewall.

## How yawast finds it

The [`network.ports`](/checks/#network.ports) check (Open ports): Connects to the 999 most common TCP ports on each of the host's addresses, records the open ones, and reports cleartext administration, remote desktops, and databases among them, and databases that take anyone (no password, or the default one) (a port scan; off by default). It runs at the intrusive level, off by default (run it with `--enable network.ports`).

## References

- [OWASP ASVS 5.0 - V13.2.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)
- [CWE-306](https://cwe.mitre.org/data/definitions/306.html)
- [CWE-1392](https://cwe.mitre.org/data/definitions/1392.html)

## Related findings

- [Cleartext Administration or File Transfer Service](/rules/network.service.cleartext/) (`network.service.cleartext`)
- [Database Reachable From the Internet](/rules/network.service.database/) (`network.service.database`)
- [Remote Desktop Reachable From the Internet](/rules/network.service.remote-access/) (`network.service.remote-access`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
