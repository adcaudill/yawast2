---
layout: doc
title: "HTTP Request Smuggling"
permalink: /rules/http.smuggling/
section: reference
rule: http.smuggling
description: "The front end in front of the site (a load balancer, CDN, or reverse proxy) and the server behind it disagree on where a request ends: one reads Content-Length, the other Transfer-Encoding."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.smuggling</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/444.html">CWE-444</a></p>

## What it means

The front end in front of the site (a load balancer, CDN, or reverse proxy) and the server behind it disagree on where a request ends: one reads Content-Length, the other Transfer-Encoding. An attacker can then send a request whose last part the server reads as the start of the next request on the connection the front end shares between visitors, to capture other visitors' requests (with their cookies), serve them the attacker's responses, poison the cache, or reach what the front end is meant to block. Over HTTP/1.1, yawast used only requests the server waits on (timing), which leave nothing on a shared connection: the server waited for the rest of a body the front end had already sent, repeatedly, while a control with the same headers was answered at once. The techniques H2.TE and H2.CL (at --level dangerous only) are an HTTP/2 front end passing on to an HTTP/1.1 server transfer-encoding: chunked, or a content-length that doesn't match the body the HTTP/2 stream carried (as Varnish did before 6.6.1, CVE-2021-36740): found the same way, then confirmed, when the finding is certain, by leaving the start of a request for a random path on the server's connection and receiving its response to a following request. CL.0 (at --level dangerous only) is HAProxy's header name overflow (CVE-2021-40346): a name over 255 characters made it send the server no body length while it forwarded the body, so a GET smuggled in a POST's body was answered to the next request.

## Impact

An attacker can attach part of their own request to the next visitor's request on the connection your front end shares with the server: to read that visitor's request (with their session cookie), serve them a response of the attacker's choosing, poison your cache, or reach paths the front end is meant to block.

## How it works

HTTP/1.1 gives a request's body length two ways, `Content-Length` and
`Transfer-Encoding: chunked`, and a front end (load balancer, CDN, reverse
proxy) and the server behind it must agree on which one ends the request.
When they don't, the bytes one of them thinks are the end of a body, the
other reads as the start of the next request.

yawast tests this without sending anything that could reach another
visitor's request, by timing alone, as PortSwigger's research describes:

- **CL.TE**: `Content-Length: 4` and the chunked body `1\r\nA\r\nX`. A front
  end reading Content-Length forwards `1\r\nA`, and a server reading chunks
  waits for the next one; a front end reading chunks rejects the `X` at
  once.
- **TE.CL**: `Content-Length: 6` and `0\r\n\r\nX`. A front end reading
  chunks forwards `0\r\n\r\n`, and a server reading Content-Length waits for
  the sixth byte. This probe is sent only after the CL.TE probe was
  answered in time, because against a CL.TE pair its `X` would be left on
  the shared connection.

Each is tried with `Transfer-Encoding` as written and in forms that front
ends and servers have read differently: a vertical tab or form feed before
the value (CVE-2019-18277 in HAProxy's legacy mode), tabs, spaces, case, a
second header, a folded line. A probe is reported when it is slow three
times, each time after the site answers a plain request in time again and
after a control with the same headers (and a body complete either way) is
answered at once. The `type` and `transfer_encoding` fields of the evidence
say which probe and which form of the header.

Smuggling in the other direction, where the front end reads more than the
server (HAProxy's CVE-2021-40346, CL.0), can only be shown by leaving a
request on the shared connection, so yawast doesn't try it.

## How to fix it

- Upgrade the front end and the server: most desynchronizations are
  parsing bugs that have been fixed (HAProxy 2.0.6 and later for
  CVE-2019-18277).
- Have the front end reject requests with both `Content-Length` and
  `Transfer-Encoding`, or with any `Transfer-Encoding` it doesn't read
  exactly, as RFC 9112 requires, and normalize what it forwards:

```haproxy
# HAProxy: HTX mode (the default since 2.0) re-frames requests
defaults
    mode http
    option http-use-htx
```

- Speak HTTP/2 to the server behind the front end, or don't reuse the front
  end's connections to it for different clients.

## How yawast finds it

The [`http.smuggling`](/checks/#http.smuggling) check (HTTP request smuggling): Sends requests whose Content-Length and Transfer-Encoding (as written, and in forms front ends and servers read differently) disagree, timed so a back end that frames them differently from the front end waits (CL.TE, then TE.CL), and reports probes slow three times whose controls aren't. It runs at the intrusive level.

The [`http.smuggling.h2`](/checks/#http.smuggling.h2) check (HTTP/2 request smuggling (H2.TE, H2.CL)): At --level dangerous, for test systems: over HTTP/2, sends transfer-encoding: chunked with an unfinished chunked body, and a content-length longer than the body, and times the answers; then confirms by leaving the start of a request for a random path behind a finished one and finding its response in a following request's. It runs at the  level.

## References

- [PortSwigger - HTTP request smuggling](https://portswigger.net/web-security/request-smuggling)
- [PortSwigger Research - HTTP Desync Attacks](https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn)
- [RFC 9112, section 6.3 - Message body length](https://www.rfc-editor.org/rfc/rfc9112#section-6.3)
- [CWE-444](https://cwe.mitre.org/data/definitions/444.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
