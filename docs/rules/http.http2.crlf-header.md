---
layout: doc
title: "HTTP/2 Header Value With a Line Break Accepted"
permalink: /rules/http.http2.crlf-header/
section: reference
rule: http.http2.crlf-header
description: "Over HTTP/2, the server answered a request whose header value holds a line break followed by another header (CR LF, then a name and value) as it answers a plain one."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.http2.crlf-header</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/113.html">CWE-113</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/444.html">CWE-444</a></p>

## What it means

Over HTTP/2, the server answered a request whose header value holds a line break followed by another header (CR LF, then a name and value) as it answers a plain one. RFC 9113 makes such a request malformed: HTTP/2 carries header values as binary, and a front end that writes them out as HTTP/1.1 for the server behind it turns the line break into a new header, or worse (HTTP/2 request splitting and smuggling). yawast sent only a harmless header of its own after the line break. OWASP ASVS asks that such requests be refused (V4.2.4).

## How to fix it

Reject HTTP/2 requests with CR, LF, or NUL in header names or values, as RFC 9113 requires: update the server or front end, which recent versions do by default.

## How yawast finds it

The [`http.http2-headers`](/checks/#http.http2-headers) check (HTTP/2 forbidden header fields): Over HTTP/2, sends a request with connection-specific header fields, and one with a line break in a header value, and reports a server that answers either as it answers a plain request; also connection-specific fields in its responses. It runs at the safe level.

## References

- [RFC 9113 - 8.2.1 Field Validity](https://www.rfc-editor.org/rfc/rfc9113#section-8.2.1)
- [PortSwigger - HTTP/2 request smuggling (request splitting via CRLF injection)](https://portswigger.net/web-security/request-smuggling/advanced)
- [CWE-113](https://cwe.mitre.org/data/definitions/113.html)
- [CWE-444](https://cwe.mitre.org/data/definitions/444.html)

## Related findings

- [HTTP/2 Request With Connection-Specific Headers Accepted](/rules/http.http2.connection-header/) (`http.http2.connection-header`)
- [HTTP/2 Response With Connection-Specific Headers](/rules/http.http2.connection-header-sent/) (`http.http2.connection-header-sent`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
