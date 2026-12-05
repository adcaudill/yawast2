---
layout: doc
title: "ASP.NET Handlers Mapped"
permalink: /rules/app.aspnet.handlers/
section: reference
rule: app.aspnet.handlers
description: "Requests for random names with these ASP.NET extensions reach ASP.NET handlers (they return ASP.NET errors rather than a plain 404)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>app.aspnet.handlers</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/16.html">CWE-16</a></p>

## What it means

Requests for random names with these ASP.NET extensions reach ASP.NET handlers (they return ASP.NET errors rather than a plain 404). .rem and .soap mean .NET Remoting is enabled, which has a history of deserialization flaws; unused handlers add attack surface.

## How to fix it

Remove handler mappings the application does not use, especially .NET Remoting (.rem, .soap).

## How yawast finds it

The [`apps.aspnet`](/checks/#apps.aspnet) check (ASP.NET configuration): On ASP.NET sites, checks whether debugging is enabled (DEBUG verb) and which handlers are mapped. It runs at the safe level.

## References

- [CWE-16](https://cwe.mitre.org/data/definitions/16.html)

## Related findings

- [ASP.NET Debugging Enabled](/rules/app.aspnet.debug/) (`app.aspnet.debug`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
