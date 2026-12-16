# TLS remediation lab

Checks `tls.remediation`'s plan by applying it to a real server.

| Port | Server | Role |
|---|---|---|
| 9551 | nginx 1.27, configured as badssl.com is (TLS 1.0 to 1.2, CBC, RSA key exchange, no TLS 1.3) | scanned for the plan |
| 9552 | the same nginx, its TLS settings from `hardened/tls.conf` | gets the plan's configuration, and is rescanned |

```sh
docker compose up -d --build
./validate.py /path/to/yawast
docker compose down
```

`validate.py` scans 9551, writes the nginx configuration yawast proposes to
`hardened/tls.conf`, restarts 9552, and rescans it: every rule a step said
it fixes must be gone, no client may lose access, and nothing more may be
proposed. It puts `hardened/tls.conf` back afterwards. Real clients
(OpenSSL 1.0.1f, the oldest profile, and Java 8) connect to the hardened
server too, as the simulation says.
