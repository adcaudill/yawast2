---
layout: doc
title: "Tomcat JSP Upload via PUT (CVE-2017-12615, CVE-2017-12617)"
permalink: /rules/app.tomcat.put-rce/
section: reference
rule: app.tomcat.put-rce
description: "Tomcat's default servlet accepts PUT (readonly=false), and a JSP uploaded with a crafted name was run by the server: anyone can upload and execute code."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>app.tomcat.put-rce</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/434.html">CWE-434</a></p>

## What it means

Tomcat's default servlet accepts PUT (readonly=false), and a JSP uploaded with a crafted name was run by the server: anyone can upload and execute code. The scan's JSP only prints a fixed string and was left on the server as evidence.

## How to fix it

Set readonly=true for the DefaultServlet in conf/web.xml (the default), update Tomcat, and remove the uploaded file.

## How yawast finds it

The [`apps.tomcat.put`](/checks/#apps.tomcat.put) check (Tomcat JSP upload (CVE-2017-12615, CVE-2017-12617)): On Tomcat sites, uploads a harmless JSP with PUT (trailing slash, space, and ::$DATA variants) and requests it to see whether it runs. Leaves the file as evidence. It runs at the intrusive level.

## References

- [CVE-2017-12617](https://nvd.nist.gov/vuln/detail/CVE-2017-12617)
- [CVE-2017-12615](https://nvd.nist.gov/vuln/detail/CVE-2017-12615)
- [CWE-434](https://cwe.mitre.org/data/definitions/434.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
