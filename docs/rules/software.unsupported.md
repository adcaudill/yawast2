---
layout: doc
title: "Unsupported Software Version"
permalink: /rules/software.unsupported/
section: reference
rule: software.unsupported
description: "A server or application component is on a release line that its vendor no longer maintains, so it no longer receives security fixes."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>software.unsupported</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1104.html">CWE-1104</a></p>

## What it means

A server or application component is on a release line that its vendor no longer maintains, so it no longer receives security fixes.

## How to fix it

Upgrade to a supported release line.

## How yawast finds it

The [`software.versions`](/checks/#software.versions) check (Outdated software): Identifies server and application versions (Apache, nginx, IIS, PHP, ASP.NET, Tomcat, WordPress, Jenkins, Kibana, Jira, Confluence, and more) and reports those behind the current release or on a release line whose support has ended. It runs at the passive level.

## References

- [OWASP Top 10 - Vulnerable and Outdated Components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/)
- [CWE-1104](https://cwe.mitre.org/data/definitions/1104.html)

## Related findings

- [Outdated Software](/rules/software.outdated/) (`software.outdated`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
