---
layout: doc
title: "Ticketbleed"
permalink: /rules/tls.ticketbleed/
section: reference
rule: tls.ticketbleed
description: "Resuming a session from a ticket with a 1-byte session ID, the server returned a 32-byte one: the other 31 bytes are its memory (CVE-2016-9244, F5 BIG-IP), which can include other users' session data."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.ticketbleed</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

Resuming a session from a ticket with a 1-byte session ID, the server returned a 32-byte one: the other 31 bytes are its memory (CVE-2016-9244, F5 BIG-IP), which can include other users' session data. Repeated requests leak more.

## How to fix it

Update the BIG-IP software, or disable session tickets on the client SSL profile.

## How yawast finds it

The [`tls.ticketbleed`](/checks/#tls.ticketbleed) check (Ticketbleed): Resumes a session from its ticket with a 1-byte session ID and checks whether the server echoes 32 bytes. It runs at the safe level.

## References

- [CVE-2016-9244](https://nvd.nist.gov/vuln/detail/CVE-2016-9244)
- [Ticketbleed](https://filippo.io/Ticketbleed/)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
