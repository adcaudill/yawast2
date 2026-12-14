---
layout: doc
title: "File Name Injection in Content-Disposition"
permalink: /rules/inject.content-disposition/
section: reference
rule: inject.content-disposition
description: "A parameter is written into a download's Content-Disposition header without encoding: a quote in it ends the file name, and what follows becomes parameters of the header's own."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.content-disposition</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/113.html">CWE-113</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/116.html">CWE-116</a></p>

## What it means

A parameter is written into a download's Content-Disposition header without encoding: a quote in it ends the file name, and what follows becomes parameters of the header's own. An attacker's link can then choose the downloaded file's name and extension (a filename* naming an .html or .exe file), so a file served from the site is saved, and opened, as something else: the start of reflected file download attacks. OWASP ASVS asks for file names in headers to be encoded (V5.4.2) and user-supplied file names to be validated or ignored (V5.4.1).

## How to fix it

Don't take download file names from the request; if you must, keep only safe characters and encode the name as RFC 6266 describes (filename="..." with quotes and backslashes escaped, and filename* in RFC 8187 encoding for anything else), with the framework's helper for it.

## How yawast finds it

The [`inject.crlf`](/checks/#inject.crlf) check (CRLF and cookie injection): For parameters written into response headers, injects line breaks followed by a header, and reports those where the header appears (HTTP response splitting); for those written into a Set-Cookie header, an attribute after a semicolon (cookie attribute injection), or the value alone (cookie poisoning). It runs at the safe level.

## References

- [RFC 6266 - Content-Disposition in HTTP](https://www.rfc-editor.org/rfc/rfc6266)
- [OWASP ASVS 5.0 - V5.4 File Download](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x14-V5-File-Handling.md)
- [CWE-113](https://cwe.mitre.org/data/definitions/113.html)
- [CWE-116](https://cwe.mitre.org/data/definitions/116.html)

## Related findings

- [Cookie Attribute Injection](/rules/inject.cookie.attribute/) (`inject.cookie.attribute`)
- [Request Input Sets a Cookie](/rules/inject.cookie.reflected/) (`inject.cookie.reflected`)
- [CRLF Injection (HTTP Response Splitting)](/rules/inject.crlf/) (`inject.crlf`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
