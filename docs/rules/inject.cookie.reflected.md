---
layout: doc
title: "Request Input Sets a Cookie"
permalink: /rules/inject.cookie.reflected/
section: reference
rule: inject.cookie.reflected
description: "A request parameter's value is written into a cookie the response sets (cookie poisoning): a value of yawast's came back as the cookie's value."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.cookie.reflected</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/472.html">CWE-472</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/20.html">CWE-20</a></p>

## What it means

A request parameter's value is written into a cookie the response sets (cookie poisoning): a value of yawast's came back as the cookie's value. A link or form that sets the parameter plants that value in the victim's browser, where it reaches any code that trusts the site's own cookies (a cookie shown on a page without encoding becomes XSS anyone can deliver, a cookie used in a query becomes injection they can trigger). The semicolon was encoded or refused, so no attributes can be added. The evidence names the cookie.

## How to fix it

Don't set cookies from request parameters unless the value is checked against what it may be (a known language code, say), and treat cookies as user input wherever they're read.

## How yawast finds it

The [`inject.crlf`](/checks/#inject.crlf) check (CRLF and cookie injection): For parameters written into response headers, injects line breaks followed by a header, and reports those where the header appears (HTTP response splitting); for those written into a Set-Cookie header, an attribute after a semicolon (cookie attribute injection), or the value alone (cookie poisoning). It runs at the safe level.

## References

- [OWASP - Testing for Cookies Attributes](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes)
- [ZAP - Cookie Poisoning (10029)](https://www.zaproxy.org/docs/alerts/10029/)
- [CWE-472](https://cwe.mitre.org/data/definitions/472.html)
- [CWE-20](https://cwe.mitre.org/data/definitions/20.html)

## Related findings

- [File Name Injection in Content-Disposition](/rules/inject.content-disposition/) (`inject.content-disposition`)
- [Cookie Attribute Injection](/rules/inject.cookie.attribute/) (`inject.cookie.attribute`)
- [CRLF Injection (HTTP Response Splitting)](/rules/inject.crlf/) (`inject.crlf`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
