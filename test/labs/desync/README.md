# Desync and HTTP/2 lab

Servers that answer requests without reading their bodies (vulnerable and
fixed releases), for validating `http.desync` and `http.desync.confirm`;
and servers that speak HTTP/2 offered, hidden, or not at all, for
`http.http2`.

| Service | Port | What |
|---|---|---|
| httpd2452 | 8561 | Apache httpd 2.4.52 with its core `Timeout` (60s), a `Redirect` (CVE-2022-22720) |
| httpd2453 | 8562 | the same, 2.4.53 (fixed) |
| httpd2452-reqtimeout | 8572 | 2.4.52 with `mod_reqtimeout` as the image enables it |
| varnish701 | 8563 | Varnish 7.0.1 answering `/old` and `/blocked` itself (`synth`), in front of nginx (CVE-2022-23959) |
| varnish702 | 8564 | the same, 7.0.2 (fixed) |
| nginx | 8565 | nginx 1.27 |
| envoy | 8566, 8567 (TLS) | Envoy with `codec_type: AUTO`, offering only `http/1.1` in ALPN |
| nginx-h2 | 8568, 8569 (TLS) | nginx with `http2 on` |
| nginx-h1 | 8570, 8571 (TLS) | nginx without HTTP/2 |

## Running it

```sh
docker compose -f test/labs/desync/compose.yaml up -d --build
python3 test/labs/desync/probe.py "$(which yawast)"
docker compose -f test/labs/desync/compose.yaml down -v
```

`probe.py` scans each server with `http.desync` at `--level intrusive` and
`http.desync.confirm` at `--level dangerous`, and each HTTP/2 target with
`http.http2`, and compares the results with
[expected.json](expected.json). A server that isn't vulnerable keeps the
desync probes waiting for the body they never send until its own timeout
(60s for Apache), so a run takes a few minutes.

## What it showed

| Service | Found |
|---|---|
| httpd2452 | pause-based desync on the redirect, firm at intrusive (it answered after 60s and kept the connection open), certain at dangerous |
| varnish701 | pause-based desync on `/old` (a `synth` redirect), after 5s; certain at dangerous |
| httpd2453, httpd2452-reqtimeout, varnish702, nginx | - |
| envoy | HTTP/2 accepted but not offered (TLS), h2c (plain) |
| nginx-h2 | HTTP/2 offered (TLS), h2c (plain) |
| nginx-h1 | no HTTP/2 |

- A request that announces a body and never sends it waits for the
  server's timeout. Apache httpd 2.4.52, after its core `Timeout`, answers
  the redirect (301) and keeps the connection open: whatever comes next is
  read as a new request. 2.4.53 answers 408 and closes. With
  `mod_reqtimeout` (enabled in the official image, and in Debian's), 2.4.52
  answers after 20s and closes too: the CVE shows only with the core
  timeout, as PortSwigger's research found it.
- Varnish 7.0.1 answers its own `synth` responses after its 5s idle
  timeout and keeps the connection open; 7.0.2 adds `Connection: close`.
  Requests Varnish passes to nginx are answered by nginx, which waits for
  the body: only endpoints a server answers itself are affected, so
  `http.desync` tries the target, a redirect the crawl followed, a static
  file, and a missing one.
- nginx answers some requests (405, 301) before their body arrives and
  keeps the connection open, but discards the body as it comes: an
  immediate answer isn't a desync. Telling it apart from a server that
  reads the body as a request (a client-side desync) needs the body sent,
  which reaches a shared connection if a front end pools them, so only
  `http.desync.confirm`, at `--level dangerous`, does it. No server here
  has that flaw (PortSwigger found it in Akamai, Cisco ASA, and Pulse
  Secure); it is validated against a simulated server in the unit tests.
- At `--level dangerous`, a complete GET of a random path is sent as the
  body after the paused request's answer, and a GET of the site after it
  on the same connection: Apache 2.4.52 and Varnish 7.0.1 answer the second
  with the random path's 404.
- Envoy's `AUTO` codec reads HTTP/2 whenever a connection starts with its
  preface, whatever ALPN chose: with ALPN offering only `http/1.1`, HTTP/2
  is there for a client that just speaks it. nginx with `http2 on` offers
  it in ALPN, and both accept h2c (prior knowledge) on their plain ports.
