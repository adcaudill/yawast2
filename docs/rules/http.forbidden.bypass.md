---
layout: doc
title: "Access Rule Bypassed"
permalink: /rules/http.forbidden.bypass/
section: reference
rule: http.forbidden.bypass
description: "A URL the site refuses (401, 403, or a redirect to sign in) is served another way: with its path written differently (a trailing slash, a matrix parameter such as ..;/ that Tomcat and Spring drop, %2e, upper case, a trailing %0a that Spring Security's regex matchers missed before 5.6.4, CVE-2022-22978, a leading /."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.forbidden.bypass</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/284.html">CWE-284</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/863.html">CWE-863</a></p>

## What it means

A URL the site refuses (401, 403, or a redirect to sign in) is served another way: with its path written differently (a trailing slash, a matrix parameter such as ..;/ that Tomcat and Spring drop, %2e, upper case, a trailing %0a that Spring Security's regex matchers missed before 5.6.4, CVE-2022-22978, a leading /. or /x/..; that Apache Shiro's rules missed, CVE-2010-3863 and CVE-2020-1957), after an open directory and ../ (/res/../admin, which a rule allowing the directory by its prefix passes, as TeamCity's did, CVE-2024-27199), through a front end's rewrite header (X-Original-URL), or with the client's address claimed as loopback in a header anyone can send. The rule refusing it matches the request as written, or trusts the header, while the application serves what it maps the request to. The evidence names the way, and the same way for a path that doesn't exist got nothing.

## How to fix it

Enforce access in the application, on the path it actually serves, not (only) in a front end matching URLs as written. Normalize paths before matching rules; don't honour X-Original-URL or X-Rewrite-URL from clients; take the client's address only from proxies you run.

## How yawast finds it

The [`http.forbidden-bypass`](/checks/#http.forbidden-bypass) check (Access rules bypassed (401, 403)): Requests URLs the site refused (401, 403, or a redirect to sign in) with the path written other ways, after an open directory and ../, with a front end's rewrite headers, and with loopback client-address headers, and reports a page that comes back where a path that doesn't exist doesn't. It runs at the safe level.

## References

- [OWASP WSTG - Testing for Bypassing Authorization Schema](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/02-Testing_for_Bypassing_Authorization_Schema)
- [CWE-284](https://cwe.mitre.org/data/definitions/284.html)
- [CWE-863](https://cwe.mitre.org/data/definitions/863.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
