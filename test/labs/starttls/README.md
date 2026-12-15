# STARTTLS lab

For `yawast tls --starttls` with the protocols added after the mail ones:
real servers that negotiate TLS in-band, each with a self-signed
certificate.

| Port | Server | `--starttls` |
|---|---|---|
| 9471 | Dovecot 2.4 LMTP | `lmtp` |
| 9472 | Dovecot 2.4 ManageSieve (Pigeonhole) | `sieve` |
| 9473 | INN 2.7 (nnrpd) | `nntp` |
| 9474 | xrdp | `rdp` |
| 9475 | MySQL 8.4 | `mysql` |

```sh
docker compose up -d
yawast tls 127.0.0.1:9475 --starttls mysql
```

Each should enumerate TLS 1.2 and 1.3 and read the certificate; the
certificates are self-signed, so `tls.cert.untrusted` is expected.
