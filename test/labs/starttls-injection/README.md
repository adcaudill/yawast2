# STARTTLS command injection lab

Servers for `tls.starttls-injection` (`yawast tls --starttls ...`), which
sends a harmless command in the same packet as STARTTLS and checks whether
the server answers it over TLS (CVE-2011-0411).

| Port | Server | Expected |
|---|---|---|
| 9531 | Postfix 2.7.2, built from source | vulnerable: answers the NOOP over TLS (`250 2.0.0 Ok`) |
| 9532 | Postfix 2.7.3, the fix | not vulnerable: discards it |

```sh
docker compose up -d --build
./validate.py /path/to/yawast
docker compose down
```

Both are x86-64 builds of the 2011 sources (emulated on arm64) on Ubuntu
14.04's compiler and OpenSSL. Postfix 2.7 has no ECDHE and a 1024-bit DH
group, so a current OpenSSL client refuses it at its default security
level; the probe offers every suite Go has.

The other behaviour a correct server can show, reading the command as the
start of the TLS handshake and refusing it with an alert, is Dovecot's
(`../starttls`, LMTP and ManageSieve), and is in the unit tests.
