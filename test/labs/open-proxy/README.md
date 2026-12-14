# Open proxies, Host routing, httpoxy, and SSRF through headers

Proxies and front ends configured well and badly, on a Docker network that
nothing leaves:

- dnsmasq answers `example.com` and `info.cern.ch` with a stand-in for
  their pages, and sends `*.oast.lab` to a self-hosted interactsh-server;
- a fake metadata service sits at 169.254.169.254: AWS IMDSv1's index with
  made-up values (the ssrf lab's).

| Port | Target | |
|---|---|---|
| 9170 | interactsh-server (API) | token `lab-only-oob-token` |
| 9171 | Squid, `http_access allow all` | open proxy |
| 9172 | Squid as a reverse proxy (`accel`) for the app | safe |
| 9180 | Squid allowing `CONNECT` to any port, and nothing else | open (tunnels) |
| 9173 | Apache httpd, a site with `ProxyRequests On` and `AllowCONNECT` | open proxy |
| 9174 | Apache httpd, `ProxyPass /` to the app | safe |
| 9175 | nginx, `proxy_pass http://$host$request_uri` | Host routing |
| 9176 | nginx, `proxy_pass` to the app | safe |
| 9177 | nginx and PHP 7.0.8 FPM; the page fetches rates with Guzzle 6.2.0 | httpoxy |
| 9178 | the same with `fastcgi_param HTTP_PROXY ""` | safe |
| 9179 | Flask blog: its link checker fetches the Referer, its stats resolve X-Forwarded-For; `/safe/` does neither | SSRF through headers |

```sh
docker compose -f test/labs/open-proxy/compose.yaml up -d --build
O='--oob http://127.0.0.1:9170 --oob-domain oast.lab --oob-token lab-only-oob-token --oob-wait 8s'
for p in 9171 9172 9173 9174 9175 9176 9177 9178 9179 9180; do
  yawast scan http://127.0.0.1:$p/ $O --checks 'recon.*,discovery.crawl,http.open-proxy,http.host-routing,http.httpoxy,inject.ssrf'
done
docker compose -f test/labs/open-proxy/compose.yaml down
```

(In zsh, `${=O}` for `$O`.)

## Results

| Port | Found |
|---|---|
| 9171, 9173 | `http.open-proxy` (absolute URL), `inject.ssrf.cloud-metadata` (open proxy) |
| 9180 | `http.open-proxy` (CONNECT tunnel), `inject.ssrf.cloud-metadata` (CONNECT tunnel) |
| 9175 | `http.host-header.routing` (outside pages), `inject.ssrf.cloud-metadata` (Host routing, and as an open proxy), `http.open-proxy` (nginx takes `$host` from an absolute URL too) |
| 9177 | `http.httpoxy`, firm |
| 9179 | `inject.ssrf` in Referer (certain) and X-Forwarded-For (firm, a lookup) |
| 9172, 9174, 9176, 9178, 9179 `/safe/` | nothing |

Notes:

- The outside pages are two on unrelated hosting: example.com, behind
  Cloudflare, and info.cern.ch, on CERN's own servers. A CDN edge serves
  example.com to anyone who names it, and so would look like a proxy on
  any site behind Cloudflare. Only a server that fetches serves both.
- Httpoxy is firm, not certain: Guzzle sends the proxied request with the
  real host (`Host: example.com`), so interactsh can tie only the lookup to
  the payload.
- Guzzle 6.2.0 is vulnerable on purpose; the build lets Composer install
  it despite its advisories, pinned to PHP 7.0.8's platform.
- nginx needs `ipv6=off` on its resolver here: dnsmasq answers AAAA
  queries for its addresses with A records, which nginx rejects.
