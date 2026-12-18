---
layout: doc
title: "CRLF Injection (HTTP Response Splitting)"
permalink: /rules/inject.crlf/
section: reference
rule: inject.crlf
description: "A parameter is written into a response header without removing line breaks: a line break followed by a header of the scanner's came back as a separate header."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.crlf</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/93.html">CWE-93</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/113.html">CWE-113</a></p>

## What it means

A parameter is written into a response header without removing line breaks: a line break followed by a header of the scanner's came back as a separate header. An attacker can add headers (Set-Cookie to fix a session, or a Location) to responses for links they send, and with a blank line, a body of their choosing (cross-site scripting), or poison caches. The evidence names the line break that worked; a bare CR (technique cr, firm) is read from the raw header block, which ends a line for some clients and proxies though not for others.

## Impact

An attacker adds headers to responses for links they send: a `Set-Cookie` that fixes the victim's session, a redirect, or, with a blank line, a response body of their own (cross-site scripting). Behind a cache, the forged response can be served to everyone.

## How it works

The application copies the parameter into a response header (a redirect's
`Location`, a cookie, a language header) without removing line breaks, so a
CR LF in the value starts a new header. yawast confirms it by adding a header
of its own and finding it in the response.

## How to fix it

Use the framework's functions to set headers and redirects, which reject or
strip line breaks (current versions of most frameworks do), and reject CR and
LF in values you put into headers yourself. Values that end up in headers
should be validated for what they are (a language code, a path) rather than
passed through.

## How yawast finds it

The [`inject.crlf`](/checks/#inject.crlf) check (CRLF and cookie injection): For parameters written into response headers, injects line breaks followed by a header, and reports those where the header appears (HTTP response splitting); for those written into a Set-Cookie header, an attribute after a semicolon (cookie attribute injection), or the value alone (cookie poisoning). It runs at the safe level.

## References

- [OWASP - CRLF Injection](https://owasp.org/www-community/vulnerabilities/CRLF_Injection)
- [CWE-93](https://cwe.mitre.org/data/definitions/93.html)
- [CWE-113](https://cwe.mitre.org/data/definitions/113.html)

## Related findings

- [File Name Injection in Content-Disposition](/rules/inject.content-disposition/) (`inject.content-disposition`)
- [Cookie Attribute Injection](/rules/inject.cookie.attribute/) (`inject.cookie.attribute`)
- [Request Input Sets a Cookie](/rules/inject.cookie.reflected/) (`inject.cookie.reflected`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
