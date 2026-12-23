---
layout: doc
title: "Outdated Software"
permalink: /rules/software.outdated/
section: reference
rule: software.outdated
description: "A server or application component is older than the latest release of its maintained release line, and may be missing security fixes."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>software.outdated</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1104.html">CWE-1104</a></p>

## What it means

A server or application component is older than the latest release of its maintained release line, and may be missing security fixes. The evidence records the product, the detected and latest versions, and where the version was observed. Versions read from OS distribution banners (for example "(Ubuntu)") are reported as tentative, because distributions backport fixes without changing the version number.

## How to fix it

Update to the latest release of the line, and remove version details from banners (Server, X-Powered-By, error pages, generator tags).

## How yawast finds it

The [`ssh.software`](/checks/#ssh.software) check (Outdated SSH server): Compares the server's OpenSSH or Dropbear version with the latest release. It runs at the passive level.

The [`software.versions`](/checks/#software.versions) check (Outdated software): Identifies server and application versions (Apache, nginx, IIS, PHP, ASP.NET, Tomcat, WordPress, Jenkins, Kibana, Jira, Confluence, and more) and reports those behind the current release or on a release line whose support has ended. It runs at the passive level.

## References

- [CWE-1104](https://cwe.mitre.org/data/definitions/1104.html)

## Related findings

- [Unsupported Software Version](/rules/software.unsupported/) (`software.unsupported`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
