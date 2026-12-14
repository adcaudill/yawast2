---
layout: doc
title: "Bash Shellshock in a CGI Script (CVE-2014-6271)"
permalink: /rules/app.bash.shellshock/
section: reference
rule: app.bash.shellshock
description: "A CGI script runs under a bash from before its September 2014 patches, which executes the commands after a function definition in an environment variable; CGI servers put every request header in the environment."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>app.bash.shellshock</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/78.html">CWE-78</a></p>

## What it means

A CGI script runs under a bash from before its September 2014 patches, which executes the commands after a function definition in an environment variable; CGI servers put every request header in the environment. A header holding a function definition and an echo of a product came back with the product, which only a shell computes (or, out of band, made the server look up a host). The evidence names the header and the flaw: CVE-2014-6271, or CVE-2014-6278, the parser bug the first patches left. Anyone can run commands on the server as the web server's user, without signing in.

## How to fix it

Update bash (every 4.3 release from patch 27 on, and later majors are fixed), and remove CGI scripts that aren't needed; scripts that are should not run bash, directly or through system() where /bin/sh is bash.

## How yawast finds it

The [`apps.shellshock`](/checks/#apps.shellshock) check (Bash Shellshock in CGI scripts (CVE-2014-6271, CVE-2014-6278)): Sends CGI scripts (crawled, and common names under /cgi-bin/) function definitions in headers that echo the product of two random numbers, reporting the product in the response (and, with --oob, a lookup). It runs at the safe level.

## References

- [CVE-2014-6271](https://nvd.nist.gov/vuln/detail/CVE-2014-6271)
- [CVE-2014-6278](https://nvd.nist.gov/vuln/detail/CVE-2014-6278)
- [CISA - GNU Bourne-Again Shell (Bash) 'Shellshock' Vulnerability](https://www.cisa.gov/news-events/alerts/2014/09/25/gnu-bourne-again-shell-bash-shellshock-vulnerability-cve-2014-6271cve-2014-7169-cve-2014-7186-cve)
- [CWE-78](https://cwe.mitre.org/data/definitions/78.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
