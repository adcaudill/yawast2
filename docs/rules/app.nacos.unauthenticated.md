---
layout: doc
title: "Nacos Without Authentication"
permalink: /rules/app.nacos.unauthenticated/
section: reference
rule: app.nacos.unauthenticated
description: "Nacos runs with authentication off (nacos.core.auth.enabled=false, the default before 2.2.2): its API served the role list without credentials."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>app.nacos.unauthenticated</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/306.html">CWE-306</a></p>

## What it means

Nacos runs with authentication off (nacos.core.auth.enabled=false, the default before 2.2.2): its API served the role list without credentials. Anyone can read and change every configuration it serves (with the database and service credentials they hold), and services' registrations, steering clients to servers of their own.

## How to fix it

Turn authentication on (nacos.core.auth.enabled=true), with a non-default token secret and server identity key and value, change the nacos user's password, and keep Nacos off networks that don't need it.

## How yawast finds it

The [`apps.nacos`](/checks/#apps.nacos) check (Nacos without authentication, and its User-Agent bypass (CVE-2021-29441)): On Nacos, reads the role list without credentials, and with the User-Agent Nacos-Server: served either way, authentication is off; refused without it and served with it, it's bypassed. GET requests only. It runs at the safe level.

## References

- [Nacos - Authentication](https://nacos.io/en/docs/latest/manual/admin/auth/)
- [CWE-306](https://cwe.mitre.org/data/definitions/306.html)

## Related findings

- [Nacos Authentication Bypass by User-Agent (CVE-2021-29441)](/rules/app.nacos.cve-2021-29441/) (`app.nacos.cve-2021-29441`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
