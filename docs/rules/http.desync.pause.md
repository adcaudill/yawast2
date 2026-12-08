---
layout: doc
title: "Pause-Based Desync"
permalink: /rules/http.desync.pause/
section: reference
rule: http.desync.pause
description: "When a request's body doesn't come, the server answers once its own timeout passes and keeps the connection open, so a body sent after its answer is read as a new request."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.desync.pause</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/444.html">CWE-444</a></p>

## What it means

When a request's body doesn't come, the server answers once its own timeout passes and keeps the connection open, so a body sent after its answer is read as a new request. A page on any site can make a visitor's browser do this on its own connection (pause, then send the rest), and turn the visitor's next request on that connection into one of the attacker's choosing; a front end that forwards the rest of a body later does it on a connection it shares between visitors. yawast announced a body and never sent it: the server answered after waiting and didn't close the connection.

## Impact

A page on any site a visitor opens can make their browser send a request to your server, pause, and send the rest: your server then reads the rest as the visitor's next request on that connection, so the attacker chooses what the visitor's browser gets back (a stored XSS payload, a redirect), or captures the visitor's next request with its cookies. Behind a front end that forwards bodies late, the same happens between visitors.

## How it works

When a request announces a body (`Content-Length`) and the body doesn't
come, a server must either keep waiting or give up and close the
connection: it can't know where the next request starts. A server that
answers once its timeout passes and keeps the connection open reads
whatever arrives next, the rest of that body, as a new request.

yawast sends POSTs that announce a body and never send it, to the
endpoints servers often answer themselves (the target, a redirect the crawl
followed, a static file, a missing one), all at once, and waits up to 75
seconds, longer than common server timeouts. It reports a server that
answered after waiting and kept the connection open. Nothing else is sent,
so nothing can reach another visitor's request. At `--level dangerous`
(`http.desync.confirm`, for test systems), it then sends the body, a GET of
a random path, and a GET of the site after it, on the same connection:
when the second gets the random path's answer, the finding is certain.

A server that answers before the body arrives isn't reported by this
rule: nginx does so for some requests and discards the body as it comes.
One that instead reads the body as a request is a client-side desync
(`http.desync.client`), which can only be shown by sending the body, at
`--level dangerous`.

## How to fix it

- Upgrade: Apache httpd 2.4.53 (CVE-2022-22720) and Varnish 7.0.2 and
  6.0.10 (CVE-2022-23959) close the connection.
- Until then, close the connection yourself when a request with a body is
  answered without reading it:

```apache
# Apache httpd: mod_reqtimeout closes connections whose body times out
RequestReadTimeout header=20-40,MinRate=500 body=20,MinRate=500
```

```vcl
# Varnish: from VSV00008
sub vcl_synth {
    if (req.proto != "HTTP/2.0" && (req.http.Content-Length || req.http.Transfer-Encoding)) {
        set resp.http.Connection = "close";
    }
}
```

## How yawast finds it

The [`http.desync`](/checks/#http.desync) check (Pause-based desync): Sends requests that announce a body and never send it to endpoints where servers answer for themselves, and reports servers that answer once their timeout passes and keep the connection open, so a body sent later would be read as a new request. It runs at the intrusive level.

The [`http.desync.confirm`](/checks/#http.desync.confirm) check (Desync confirmation (client-side and pause-based)): At --level dangerous: sends a GET of a random path as the body of requests the server answered without reading their body, and a GET of the target after it on the same connection, and reports servers that answer the follow-up with the random path's response (client-side and pause-based desync). It runs at the  level.

## References

- [PortSwigger Research - Browser-Powered Desync Attacks](https://portswigger.net/research/browser-powered-desync-attacks)
- [Apache httpd security advisories (CVE-2022-22720)](https://httpd.apache.org/security/vulnerabilities_24.html)
- [Varnish VSV00008 (CVE-2022-23959)](https://www.varnish.org/docs/security/vsv00008/)
- [CWE-444](https://cwe.mitre.org/data/definitions/444.html)

## Related findings

- [Client-Side Desync](/rules/http.desync.client/) (`http.desync.client`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
