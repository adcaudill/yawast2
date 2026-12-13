---
layout: doc
title: "Httpoxy (Proxy Header Used as HTTP_PROXY)"
permalink: /rules/http.httpoxy/
section: reference
rule: http.httpoxy
description: "The application takes the request's Proxy header as the proxy for its own outbound requests: CGI and CGI-like servers pass the header to it as HTTP_PROXY, which many HTTP clients read (CVE-2016-5385 in PHP, CVE-2016-5386 in Go, CVE-2016-5387 in Apache httpd, CVE-2016-5388 in Tomcat, CVE-2016-1000110 in Python)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.httpoxy</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/601.html">CWE-601</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/454.html">CWE-454</a></p>

## What it means

The application takes the request's Proxy header as the proxy for its own outbound requests: CGI and CGI-like servers pass the header to it as HTTP_PROXY, which many HTTP clients read (CVE-2016-5385 in PHP, CVE-2016-5386 in Go, CVE-2016-5387 in Apache httpd, CVE-2016-5388 in Tomcat, CVE-2016-1000110 in Python). Given an out-of-band host in the header, the server connected to it (a lookup alone is firm). Anyone can then route the application's requests to backend APIs, payment providers, or others through a server they control, reading and changing them, credentials included.

## How to fix it

Strip the Proxy request header at the web server or proxy in front of the application (for example, RequestHeader unset Proxy, or fastcgi_param HTTP_PROXY "" in nginx), and update the language's runtime and HTTP clients, which now ignore HTTP_PROXY under CGI.

## How yawast finds it

The [`http.httpoxy`](/checks/#http.httpoxy) check (Httpoxy (Proxy header taken as HTTP_PROXY)): Sends a Proxy header naming an out-of-band host, and reports the server sending its own requests through it (needs --oob). It runs at the safe level.

## References

- [httpoxy.org](https://httpoxy.org/)
- [CERT/CC - VU#797896](https://www.kb.cert.org/vuls/id/797896)
- [CVE-2016-5385](https://nvd.nist.gov/vuln/detail/CVE-2016-5385)
- [CWE-601](https://cwe.mitre.org/data/definitions/601.html)
- [CWE-454](https://cwe.mitre.org/data/definitions/454.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
