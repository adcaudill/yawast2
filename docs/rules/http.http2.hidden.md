---
layout: doc
title: "HTTP/2 Accepted but Not Offered"
permalink: /rules/http.http2.hidden/
section: reference
rule: http.http2.hidden
description: "The server doesn't offer HTTP/2 when a client asks in TLS (ALPN), but answers HTTP/2 when a client simply starts speaking it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.http2.hidden</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/444.html">CWE-444</a></p>

## What it means

The server doesn't offer HTTP/2 when a client asks in TLS (ALPN), but answers HTTP/2 when a client simply starts speaking it. That HTTP/2 has its own parser, and behind a front end that converts it to HTTP/1.1 its own request smuggling, which tools and audits that go by what the server offers don't test.

## How to fix it

Turn HTTP/2 off where it isn't meant to be served (Envoy: codec_type HTTP1 rather than AUTO), or offer it in ALPN so it's tested like the rest of the site.

## How yawast finds it

The [`http.http2`](/checks/#http.http2) check (HTTP/2 support): Offers HTTP/2 in TLS (ALPN), and sends HTTP/2's preface without it, and over plain HTTP, to find HTTP/2 the server accepts but doesn't offer. It runs at the safe level.

## References

- [PortSwigger Research - HTTP/2, the sequel is always worse](https://portswigger.net/research/http2)
- [CWE-444](https://cwe.mitre.org/data/definitions/444.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
