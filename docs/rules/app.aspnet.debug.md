---
layout: doc
title: "ASP.NET Debugging Enabled"
permalink: /rules/app.aspnet.debug/
section: reference
rule: app.aspnet.debug
description: "The application accepts the DEBUG verb, so compilation debugging is enabled (debug=\"true\" in web.config)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>app.aspnet.debug</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/11.html">CWE-11</a></p>

## What it means

The application accepts the DEBUG verb, so compilation debugging is enabled (debug="true" in web.config). Debug builds are slower, can disclose detailed errors, and remote debugging should never be possible in production.

## How to fix it

Set &lt;compilation debug="false"/&gt; in web.config for production.

## How yawast finds it

The [`apps.aspnet`](/checks/#apps.aspnet) check (ASP.NET configuration): On ASP.NET sites, checks whether debugging is enabled (DEBUG verb) and which handlers are mapped. It runs at the safe level.

## References

- [Microsoft - How to disable debugging for ASP.NET applications](https://learn.microsoft.com/en-us/troubleshoot/developer/webapps/aspnet/development/disable-debugging-application)
- [CWE-11](https://cwe.mitre.org/data/definitions/11.html)

## Related findings

- [ASP.NET Handlers Mapped](/rules/app.aspnet.handlers/) (`app.aspnet.handlers`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
