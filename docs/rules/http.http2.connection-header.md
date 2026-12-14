---
layout: doc
title: "HTTP/2 Request With Connection-Specific Headers Accepted"
permalink: /rules/http.http2.connection-header/
section: reference
rule: http.http2.connection-header
description: "Over HTTP/2, the server answered a request carrying connection-specific header fields (connection, keep-alive) as it answers a plain one."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.http2.connection-header</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/444.html">CWE-444</a></p>

## What it means

Over HTTP/2, the server answered a request carrying connection-specific header fields (connection, keep-alive) as it answers a plain one. RFC 9113 makes such a request malformed, to be refused: HTTP/2 has no connection options, and a front end that turns HTTP/2 into HTTP/1.1 for the server behind it passes them on, where they do mean something (with transfer-encoding, the start of HTTP/2 request smuggling, which yawast doesn't try). OWASP ASVS asks that such messages be neither sent nor accepted (V4.2.3).

## How to fix it

Reject HTTP/2 requests with connection-specific header fields (connection, keep-alive, proxy-connection, transfer-encoding, upgrade), as current versions of nginx, Envoy, HAProxy, and Go do: update the server or front end, or configure it to.

## How yawast finds it

The [`http.http2-headers`](/checks/#http.http2-headers) check (HTTP/2 forbidden header fields): Over HTTP/2, sends a request with connection-specific header fields, and one with a line break in a header value, and reports a server that answers either as it answers a plain request; also connection-specific fields in its responses. It runs at the safe level.

## References

- [RFC 9113 - 8.2.2 Connection-Specific Header Fields](https://www.rfc-editor.org/rfc/rfc9113#section-8.2.2)
- [OWASP ASVS 5.0 - V4.2 HTTP Message Structure Validation](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)
- [CWE-444](https://cwe.mitre.org/data/definitions/444.html)

## Related findings

- [HTTP/2 Response With Connection-Specific Headers](/rules/http.http2.connection-header-sent/) (`http.http2.connection-header-sent`)
- [HTTP/2 Header Value With a Line Break Accepted](/rules/http.http2.crlf-header/) (`http.http2.crlf-header`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
