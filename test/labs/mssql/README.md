# MS-SQL lab

SQL Server for `yawast tls --starttls mssql`. TDS 7.x negotiates TLS in its
PRELOGIN exchange and carries the TLS handshake inside TDS PRELOGIN
packets; after the handshake, TLS records go over TCP unframed.

| Port | Server | Expected |
|---|---|---|
| 9541 | SQL Server 2022 (Microsoft's image), its defaults | its self-signed certificate (`SSL_Self_Signed_Fallback`), TLS 1.2 alone, eight suites in the server's order, every TLS check completing |

```sh
docker compose up -d
./validate.py /path/to/yawast
docker compose down
```

The image is x86-64 only (emulated on arm64) and takes a minute or so to
start; `validate.py` waits for it. Its suites and certificate match nmap's
`ssl-enum-ciphers` and `ssl-cert` on the same server. Nothing logs in: after
the handshake SQL Server expects a login, and yawast sends none.

SQL Server 2022's strict encryption (TDS 8.0) starts TLS at once, like
HTTPS: scan such a server without `--starttls`.
