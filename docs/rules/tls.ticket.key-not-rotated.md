---
layout: doc
title: "Session Ticket Key Not Rotated"
permalink: /rules/tls.ticket.key-not-rotated/
section: reference
rule: tls.ticket.key-not-rotated
description: "The server's session tickets carry the same key name as a baseline scan from a day or more earlier: the key that encrypts its session tickets hasn't been rotated since."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.ticket.key-not-rotated</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/324.html">CWE-324</a></p>

## What it means

The server's session tickets carry the same key name as a baseline scan from a day or more earlier: the key that encrypts its session tickets hasn't been rotated since. Anyone who obtains it (from a server's memory, a backup, or a breach) can decrypt every recorded session resumed with those tickets, and impersonate their clients, which undoes forward secrecy for them however strong the key exchange.

## How to fix it

Rotate session ticket keys at least daily (nginx: rotate ssl_session_ticket_key files with a reload; Apache: SSLSessionTicketKeyFile or let mod_ssl generate one per restart; load balancers: their key rotation settings), or turn session tickets off.

## How yawast finds it

The [`tls.ticket-key`](/checks/#tls.ticket-key) check (Session ticket key rotation): Reads the key name in the server's session tickets, at each of its addresses, and with --baseline reports a key unchanged for a day or more. It runs at the safe level.

## References

- [CWE-324](https://cwe.mitre.org/data/definitions/324.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
