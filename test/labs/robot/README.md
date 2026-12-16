# ROBOT lab

Servers for `tls.robot`, which looks for a Bleichenbacher padding oracle in
RSA key exchange (ROBOT, Return Of Bleichenbacher's Oracle Threat).

| Port | Server | Expected |
|---|---|---|
| 9491 | Erlang/OTP 20.1.6 (`ssl` 8.2.1), RSA key exchange alone | vulnerable (CVE-2017-1000385): a strong oracle |
| 9492 | Erlang/OTP 20.1.7 (`ssl` 8.2.2, the fix), the same server | not vulnerable |
| 9493 | OpenSSL 3, RSA key exchange alone | not vulnerable |
| 9494 | 9492 behind a proxy that drops some connections | not vulnerable |
| 9495 | 9491 behind the same proxy | vulnerable |

The proxy is `../legacy-tls/flaky/proxy.py`: it closes every fifth
connection, and every third with a large ClientHello, without a word. A
dropped connection must not read as an oracle, and mustn't stop the probe.

```sh
docker compose up -d --build
./validate.py /path/to/yawast
docker compose down
```

`validate.py` runs the check three times on each port. The probe only
compares the server's alerts to differently formatted premaster secrets;
it decrypts nothing.
