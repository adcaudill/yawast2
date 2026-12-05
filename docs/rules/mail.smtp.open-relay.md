---
layout: doc
title: "Open Mail Relay"
permalink: /rules/mail.smtp.open-relay/
section: reference
rule: mail.smtp.open-relay
description: "The server accepted a recipient on another domain for mail from a sender it does not serve: it relays mail for anyone."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.smtp.open-relay</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/284.html">CWE-284</a></p>

## What it means

The server accepted a recipient on another domain for mail from a sender it does not serve: it relays mail for anyone. Spammers use open relays to send in the domain's name, which gets the server and domain blocklisted. yawast stops at the recipient (it never sends a message), using reserved example domains; a server that accepts recipients and rejects messages later would also be reported.

## How to fix it

Relay only for authenticated users and the networks the server serves (Postfix smtpd_relay_restrictions; Exchange receive connectors).

## How yawast finds it

The [`mail.open-relay`](/checks/#mail.open-relay) check (Open mail relay): Tests whether a mail server accepts mail for other domains from anyone, stopping before any message is sent (reserved example domains; no DATA). It runs at the intrusive level, off by default (run it with `--enable mail.open-relay`).

## References

- [CWE-284](https://cwe.mitre.org/data/definitions/284.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
