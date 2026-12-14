---
layout: doc
title: "HTTP Parameter Pollution (Client-Side)"
permalink: /rules/inject.hpp.client/
section: reference
rule: inject.hpp.client
description: "The page writes a parameter's value into its links or form actions without URL-encoding it (HTML-encoding at most, which leaves \"\u0026\" a separator), so an encoded \"\u0026\" in the value adds a parameter of its own to them."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.hpp.client</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/235.html">CWE-235</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/88.html">CWE-88</a></p>

## What it means

The page writes a parameter's value into its links or form actions without URL-encoding it (HTML-encoding at most, which leaves "&" a separator), so an encoded "&" in the value adds a parameter of its own to them. Whoever writes a link to the page then chooses parameters on the links and forms the victim uses from it: a vote's direction, a transfer's account, a redirect target, or a second copy of a parameter the server reads differently from the client or a filter in front of it. OWASP ASVS asks for URL encoding of untrusted data in URLs (V1.2.2) and defenses against parameter pollution (V15.3.7).

## How to fix it

Build URLs with your framework's URL builder, or URL-encode each parameter value (encodeURIComponent, urlencode, url.QueryEscape) before HTML-encoding the whole URL for its attribute.

## How yawast finds it

The [`inject.hpp`](/checks/#inject.hpp) check (HTTP parameter pollution (client side)): For parameters written into a page's links or form actions, appends an encoded "&" and a parameter of its own, and reports those where the links or form actions get it as a separate parameter. It runs at the safe level.

## References

- [OWASP Testing Guide - Testing for HTTP Parameter Pollution](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/04-Testing_for_HTTP_Parameter_Pollution)
- [OWASP ASVS 5.0 - V15.3.7](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)
- [CWE-235](https://cwe.mitre.org/data/definitions/235.html)
- [CWE-88](https://cwe.mitre.org/data/definitions/88.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
