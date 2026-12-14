# Reverse proxy lab

Reverse proxies in front of servers, and the servers alone, for
validating `recon.proxy`, the default error page and proxy fingerprints,
and how the stack profile uses tiers to decide which checks can apply.

| Service | Port | Front end | Origin |
|---|---|---|---|
| nginx-apache | 8581 | nginx | Apache httpd 2.4 |
| nginx-apache2449 | 8582 | nginx | Apache httpd 2.4.49 |
| haproxy-apache | 8583 | HAProxy 3.0 (`option forwardfor`) | Apache httpd 2.4 |
| envoy-nginx | 8584 | Envoy | nginx |
| varnish-apache | 8585 | Varnish 7.6 | Apache httpd 2.4 |
| apache-tomcat | 8586 | Apache httpd 2.4 (`mod_proxy`) | Tomcat 10.1 |
| nginx-tomcat | 8587 | nginx | Tomcat 10.1 |
| squid-apache | 8588 | Squid (accelerator) | Apache httpd 2.4 |
| apache-alone | 8589 | Apache httpd 2.4 | |
| nginx-alone | 8590 | nginx | |
| tomcat-alone | 8591 | Tomcat 10.1 | |
| express-alone | 8592 | Express | |

## Running it

```sh
docker compose -f test/labs/proxy/compose.yaml up -d --build
python3 test/labs/proxy/probe.py "$(which yawast)"
docker compose -f test/labs/proxy/compose.yaml down
```

`probe.py` scans each service with `recon.proxy`, `recon.stack`, and the
Apache and Tomcat checks by pattern (so the stack decides which run, as in
a full scan), and compares the proxy observation's tiers, the stack
summary, and whether `apps.apache.traversal` and `apps.tomcat.partial-put`
ran, with [expected.json](expected.json).

## What it showed

Every front end and origin is identified, and each single server is "one
server seen". What decides it:

- **The front end** is what rejects a request whose header is longer than
  any front end allows (66KB): nginx and Apache answer with their default
  400 pages, HAProxy and Squid with theirs, and Envoy with a plain 431 and
  `Server: envoy`. A request with an invalid percent-encoding doesn't
  work: HAProxy and Envoy pass it on, and the origin rejects it.
- **The origin** is what answers a missing page: Apache's "was not found
  on this server", nginx's `<center>nginx</center>`, and Tomcat's default
  page are recognized through every front end here. A `Server` header
  naming the front end's server isn't taken as the origin's: nginx and
  Apache's `mod_proxy` replace the origin's header with their own, while
  HAProxy, Varnish, and Squid pass it on.
- **TRACE**: when the origin answers TRACE (Apache does; Tomcat refuses
  it, and nginx refuses to proxy it), its echo shows what the front end
  added: `X-Forwarded-For` from HAProxy (`option forwardfor`), and `Via`
  and `X-Forwarded-For` from Varnish and Squid.
- **Max-Forwards**: Squid and Apache's `mod_proxy` answer a TRACE with
  `Max-Forwards: 0` themselves, as RFC 9110 has proxies do (a different
  `Server`, or status, from the TRACE they forward); HAProxy, Varnish,
  nginx, and Envoy forward it regardless, so it's extra evidence where it
  works, not a test of its own.

What the tiers change, by the two checks:

- **nginx-apache**: before this, nginx's `Server` header ruled out every
  Apache check. With Apache identified behind it, they run.
- **haproxy-apache, varnish-apache, squid-apache**: the front end passes
  Apache's `Server: Apache/2.4.71` on, and with both tiers identified it's
  the origin's version, so the 2.4.49 traversal checks are skipped.
- **nginx-apache, nginx-apache2449**: Apache's version is hidden behind
  nginx (the image's error pages don't show it), so the traversal checks
  run; 2.4.49 is vulnerable behind it.
- **apache-tomcat**: `Server: Apache/2.4.71` is the front end's own (mod_proxy
  replaces Tomcat's), so the Apache traversal checks are skipped for it, and
  Tomcat 10.1.62, from its error page, skips the partial PUT check.
- **tomcat-alone**: Tomcat identified by its error page now rules out the
  Apache checks.
- **express-alone**: nothing shows Apache (no `Server` header, Express's
  own pages and ETags), so the Apache checks, which need evidence of it,
  don't run.

ETags identify the server that produced a file, and proxies pass them on:
Apache's `"size-mtime"` (mtime in microseconds) reaches the scan through
nginx, Varnish, and HAProxy, naming the origin even where the front end
replaces the `Server` header. nginx's `"mtime-size"` (seconds), Tomcat's
`W/"size-mtime"` (decimal), and Express's `W/"length-hash"` are as
distinct.
