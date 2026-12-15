# TLS client simulation lab

For `tls.clients`: OpenSSL servers configured so some clients connect and
some don't, and `validate.sh`, which compares the simulation with what the
real clients negotiate.

| Port | Server | Who can't connect |
|---|---|---|
| 9461 | TLS 1.3 only, OpenSSL 3.5's defaults | OpenSSL 1.0.1 |
| 9462 | TLS 1.2 only, the server's order (AES-256-GCM, AES-128-GCM, AES-128-CBC) | – |
| 9463 | TLS 1.2 only, the client's order, ECDHE on P-384 alone | – |
| 9464 | TLS 1.3 only, ChaCha20 alone, P-521 alone | Chrome (no P-521) |
| 9465 | TLS 1.0 only, 3DES and AES-CBC (OpenSSL 1.0.1f) | every current client |

```sh
docker compose up -d
test/labs/tls-clients/validate.sh yawast    # from the repository root
```

`validate.sh` runs each client the profiles were captured from
(`scripts/capture-tls-clients.sh`): Chrome and Apple's URLSession as
installed on macOS, Node.js and Go locally, and Firefox (Playwright),
OpenSSL 1.0.1, 1.1.1, and 3.0 (curl), Python, and Java 8, 11, 17, and 21
in Docker. Each fetches the server's `-www` page, which names the protocol
and suite the server negotiated, and the line is marked `ok` when it's what
the simulation said (or both fail).
