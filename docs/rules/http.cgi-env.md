---
layout: doc
title: "CGI Environment Set From Request Parameters (GoAhead CVE-2017-17562)"
permalink: /rules/http.cgi-env/
section: reference
rule: http.cgi-env
description: "The server sets a CGI program's environment from the request's parameters: asked with ?LD_DEBUG=help, the program answered with the dynamic loader's help in place of its page."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cgi-env</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/454.html">CWE-454</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/94.html">CWE-94</a></p>

## What it means

The server sets a CGI program's environment from the request's parameters: asked with ?LD_DEBUG=help, the program answered with the dynamic loader's help in place of its page. LD_PRELOAD set the same way loads a shared library (one posted as the body, read through /proc/self/fd/0) into the program, so anyone runs code on the server. GoAhead before 3.6.5 does this (CVE-2017-17562), on many embedded devices; exploited widely.

## How to fix it

Update GoAhead to 3.6.5 or later (it prefixes the variables it takes from the request), or the server in question; link CGI programs statically, or turn CGI off where it isn't needed.

## How yawast finds it

The [`http.cgi-env`](/checks/#http.cgi-env) check (CGI environment from request parameters (GoAhead CVE-2017-17562)): Asks CGI programs with ?LD_DEBUG=help: the dynamic loader's help in the answer means request parameters become the program's environment, LD_PRELOAD included. It runs at the safe level.

## References

- [NVD - CVE-2017-17562](https://nvd.nist.gov/vuln/detail/CVE-2017-17562)
- [elttam - GoAhead remote code execution](https://www.elttam.com.au/blog/goahead/)
- [CWE-454](https://cwe.mitre.org/data/definitions/454.html)
- [CWE-94](https://cwe.mitre.org/data/definitions/94.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
