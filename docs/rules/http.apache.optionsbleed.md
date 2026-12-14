---
layout: doc
title: "Apache httpd Optionsbleed (CVE-2017-9798)"
permalink: /rules/http.apache.optionsbleed/
section: reference
rule: http.apache.optionsbleed
description: "Apache httpd builds the Allow header of its answers to OPTIONS from freed memory: up to 2.4.27 and 2.2.34, a \u003cLimit\u003e for a method it doesn't know (in any directory's .htaccess, which a site's users may write, or the server's configuration) leaves a dangling pointer."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.apache.optionsbleed</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/416.html">CWE-416</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

Apache httpd builds the Allow header of its answers to OPTIONS from freed memory: up to 2.4.27 and 2.2.34, a &lt;Limit&gt; for a method it doesn't know (in any directory's .htaccess, which a site's users may write, or the server's configuration) leaves a dangling pointer. The header came back holding bytes that are no method (certain), or empty entries, the flaw's milder sign (firm). Repeated OPTIONS requests leak pieces of other requests in flight, with their cookies and credentials, and of the server's memory. yawast keeps only the methods and the size of the rest.

## How to fix it

Update Apache httpd to 2.4.28 or later (2.2.35 for 2.2), and remove &lt;Limit&gt; sections for methods httpd doesn't know.

## How yawast finds it

The [`http.optionsbleed`](/checks/#http.optionsbleed) check (Apache httpd Optionsbleed (CVE-2017-9798)): Sends OPTIONS a few times to the target and crawled directories, and reports an Allow header holding memory that is no method (certain), or empty entries (firm). The leaked bytes aren't kept. It runs at the safe level.

## References

- [Optionsbleed (Hanno Böck)](https://blog.fuzzing-project.org/60-Optionsbleed-HTTP-OPTIONS-method-can-leak-Apaches-server-memory.html)
- [CVE-2017-9798](https://nvd.nist.gov/vuln/detail/CVE-2017-9798)
- [CWE-416](https://cwe.mitre.org/data/definitions/416.html)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
