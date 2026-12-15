---
layout: doc
title: "Published ECH Configuration Rejected"
permalink: /rules/tls.ech.rejected/
section: reference
rule: tls.ech.rejected
description: "The host's HTTPS record publishes an Encrypted Client Hello configuration, and the server rejected a handshake that used it: either the configuration is out of date (the server sent newer ones to retry with) or ECH is off on the server."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.ech.rejected</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

The host's HTTPS record publishes an Encrypted Client Hello configuration, and the server rejected a handshake that used it: either the configuration is out of date (the server sent newer ones to retry with) or ECH is off on the server. Clients that follow the record make an extra round trip, or, without a retry, connect with the name they visit in the clear, which ECH was published to hide.

## How to fix it

Publish the configuration the server holds, and update the HTTPS record whenever the server's ECH keys change (before the old keys are retired); remove the ech parameter if ECH is turned off.

## How yawast finds it

The [`tls.ech`](/checks/#tls.ech) check (Encrypted Client Hello): Connects with the Encrypted Client Hello configuration the host's HTTPS record publishes, and reports whether the server accepts it. It runs at the safe level.

## References

- [RFC 9460 (SVCB and HTTPS records)](https://www.rfc-editor.org/rfc/rfc9460)
- [TLS Encrypted Client Hello (IETF draft)](https://datatracker.ietf.org/doc/draft-ietf-tls-esni/)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
