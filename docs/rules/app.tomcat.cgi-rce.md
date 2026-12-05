---
layout: doc
title: "Tomcat CGI Command Injection (CVE-2019-0232)"
permalink: /rules/app.tomcat.cgi-rce/
section: reference
rule: app.tomcat.cgi-rce
description: "Tomcat's CGI servlet on Windows passes query string arguments to a batch script, and an argument starting with \"\u0026\" ran a separate command (the harmless ver)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>app.tomcat.cgi-rce</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/78.html">CWE-78</a></p>

## What it means

Tomcat's CGI servlet on Windows passes query string arguments to a batch script, and an argument starting with "&" ran a separate command (the harmless ver). Anyone can run commands on the server.

## How to fix it

Update Tomcat (9.0.19, 8.5.40, 7.0.94 or later) and set enableCmdLineArguments=false for the CGI servlet, or disable CGI.

## How yawast finds it

The [`apps.tomcat.cgi`](/checks/#apps.tomcat.cgi) check (Tomcat CGI command injection (CVE-2019-0232)): On Tomcat sites, requests batch CGI scripts (crawled, or common names under cgi-bin) with "?&ver" and looks for the output of the Windows ver command. It runs at the safe level.

## References

- [CVE-2019-0232](https://nvd.nist.gov/vuln/detail/CVE-2019-0232)
- [CWE-78](https://cwe.mitre.org/data/definitions/78.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
