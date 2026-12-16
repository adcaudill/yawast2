# ALPACA across services lab

For `tls.alpaca-services`: a website and, on the same host, FTP and mail
TLS services, some sharing its certificate. Every server's certificate
comes from a lab CA (made into the `pki` volume), which `--trust-store`
supplies as yawast's trust store.

| Port | Server | Certificate | ALPN | Expected |
|---|---|---|---|---|
| 9581 | nginx (the site, `alpaca.localtest.me`) | `*.localtest.me` | | the target |
| 21 | Pure-FTPd, AUTH TLS | the site's | any | reported |
| 990 | vsftpd 3.0.5, implicit FTPS | the site's | only `ftp` (ALPACA's fix) | not reported |
| 993 | an IMAPS stand-in (`openssl s_server`) | `mail.other.test` | any | not reported |

```sh
docker compose up -d --build
./validate.py /path/to/yawast
docker compose down -v
```

ProFTPD 1.3.8, like Pure-FTPd, takes any ALPN; vsftpd from 3.0.4 (and
Ubuntu 20.04's patched 3.0.3) refuses it.
