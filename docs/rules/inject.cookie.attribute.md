---
layout: doc
title: "Cookie Attribute Injection"
permalink: /rules/inject.cookie.attribute/
section: reference
rule: inject.cookie.attribute
description: "A request parameter is written into a Set-Cookie header without encoding its semicolons: a value ending in \"; \" and an attribute of yawast's came back with the attribute in the header."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.cookie.attribute</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/113.html">CWE-113</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/20.html">CWE-20</a></p>

## What it means

A request parameter is written into a Set-Cookie header without encoding its semicolons: a value ending in "; " and an attribute of yawast's came back with the attribute in the header. A link or form that sets the parameter makes the victim's browser store the cookie with attributes the attacker chooses: a Domain that covers other subdomains, a Path, a Max-Age that keeps it for years, and the value itself. Where the cookie is the session or another security token, that's session fixation; elsewhere, a value planted for whatever reads the cookie. The evidence names the cookie.

## How to fix it

Don't build cookies from request input; where one must hold it, encode the value (percent-encoding, or the framework's cookie encoder), or reject values with semicolons, commas, and whitespace.

## How yawast finds it

The [`inject.crlf`](/checks/#inject.crlf) check (CRLF and cookie injection): For parameters written into response headers, injects line breaks followed by a header, and reports those where the header appears (HTTP response splitting); for those written into a Set-Cookie header, an attribute after a semicolon (cookie attribute injection), or the value alone (cookie poisoning). It runs at the safe level.

## References

- [PortSwigger - Cookie manipulation (DOM-based and server-side)](https://portswigger.net/web-security/dom-based/cookie-manipulation)
- [RFC 6265 - HTTP State Management Mechanism, section 4.1.1 (syntax)](https://www.rfc-editor.org/rfc/rfc6265#section-4.1.1)
- [CWE-113](https://cwe.mitre.org/data/definitions/113.html)
- [CWE-20](https://cwe.mitre.org/data/definitions/20.html)

## Related findings

- [File Name Injection in Content-Disposition](/rules/inject.content-disposition/) (`inject.content-disposition`)
- [Request Input Sets a Cookie](/rules/inject.cookie.reflected/) (`inject.cookie.reflected`)
- [CRLF Injection (HTTP Response Splitting)](/rules/inject.crlf/) (`inject.crlf`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
