# BREACH lab

For `http.breach`: Caddy (its internal CA) serving a page with an
anti-forgery token (a hidden field and a `csrf-token` meta tag) that echoes
the `q` query parameter.

| Port | Serves | Expected |
|---|---|---|
| 9443 | the page, gzip-compressed | `http.breach` (parameter `q`) |
| 9444 | the same page, not compressed | nothing |
| 9445 | a compressed page that echoes `q` with no secret on it | nothing |

```sh
docker compose up -d
yawast scan https://localhost:9443/?q=shoes --checks 'recon.root,discovery.crawl,http.breach' --tls-insecure
```

The certificate is Caddy's own; the scan reports it as untrusted, as it
should.
