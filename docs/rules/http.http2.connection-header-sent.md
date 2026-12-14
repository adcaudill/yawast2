---
layout: doc
title: "HTTP/2 Response With Connection-Specific Headers"
permalink: /rules/http.http2.connection-header-sent/
section: reference
rule: http.http2.connection-header-sent
description: "The server's HTTP/2 responses carry connection-specific header fields (such as connection or keep-alive), which RFC 9113 forbids: clients must treat such a response as malformed, so strict ones fail, and a downgrading intermediary may act on them."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.http2.connection-header-sent</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/444.html">CWE-444</a></p>

## What it means

The server's HTTP/2 responses carry connection-specific header fields (such as connection or keep-alive), which RFC 9113 forbids: clients must treat such a response as malformed, so strict ones fail, and a downgrading intermediary may act on them. OWASP ASVS asks that such messages not be sent (V4.2.3).

## How to fix it

Remove connection-specific header fields from HTTP/2 responses: an application setting Connection or Keep-Alive itself, or a proxy passing them from an HTTP/1.1 backend, is the usual cause.

## How yawast finds it

The [`http.http2-headers`](/checks/#http.http2-headers) check (HTTP/2 forbidden header fields): Over HTTP/2, sends a request with connection-specific header fields, and one with a line break in a header value, and reports a server that answers either as it answers a plain request; also connection-specific fields in its responses. It runs at the safe level.

## References

- [RFC 9113 - 8.2.2 Connection-Specific Header Fields](https://www.rfc-editor.org/rfc/rfc9113#section-8.2.2)
- [CWE-444](https://cwe.mitre.org/data/definitions/444.html)

## Related findings

- [HTTP/2 Request With Connection-Specific Headers Accepted](/rules/http.http2.connection-header/) (`http.http2.connection-header`)
- [HTTP/2 Header Value With a Line Break Accepted](/rules/http.http2.crlf-header/) (`http.http2.crlf-header`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
