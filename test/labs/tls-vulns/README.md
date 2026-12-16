# TLS vulnerability lab

Real implementations of the TLS flaws yawast tests, each beside the release
that fixed it, so the probes are checked against what vulnerable software
really does and not only against yawast's own fake servers (which share
its assumptions). OpenSSL is built from source (`Dockerfile`, `VERSION` a
git tag), every release for x86-64 (emulated on arm64) so its AES-NI code
is the same on every machine.

| Port | Server | Expected |
|---|---|---|
| 9501 | OpenSSL 1.0.1f, with SSL 2.0, zlib, and NPN | Heartbleed, CCS injection, SSL 2.0 and DROWN, SSL 3.0 and POODLE, compression, no fallback SCSV, heartbeat, NPN, client renegotiation, CVE-2016-2107 |
| 9503 | OpenSSL 1.0.1g (fixed Heartbleed) | CCS injection and CVE-2016-2107, no Heartbleed |
| 9504 | OpenSSL 1.0.1h (fixed CCS injection) | neither; still no fallback SCSV (1.0.1j added it) and CVE-2016-2107 |
| 9502 | OpenSSL 1.0.1u, the last 1.0.1 | none of the above flaws (1.0.1t fixed CVE-2016-2107) |
| 9505 | OpenSSL 1.0.1f, ECDHE on secp160r1 alone | a weak ECDH group |
| 9506 | OpenSSL 0.9.8k | renegotiation without RFC 5746 (CVE-2009-3555) |
| 9511 | OpenSSL 1.0.2g, AES-CBC-SHA suites, AES-NI | the CBC padding oracle CVE-2016-2107 |
| 9512 | OpenSSL 1.0.2h (the fix) | no padding oracle |
| 9521 | Apache httpd 2.4.63, `SSLEngine optional` on port 80 | Opossum: 101 to `Upgrade: TLS/1.0` (CVE-2025-49812) |
| 9522 | Apache httpd 2.4.64, the same | no upgrade (2.4.64 removed it) |

```sh
docker compose up -d --build
./validate.py /path/to/yawast
docker compose down
```

`validate.py` runs each server's checks three times and fails on a finding
missing or one that shouldn't be there. Nothing here is exploited: the
Heartbleed probe has the server echo only the probe's own bytes, and the
oracle probes compare alerts.

Not here, because no freely runnable vulnerable software exists: Ticketbleed
(F5 BIG-IP), POODLE-TLS and the other CBC padding oracles found in load
balancers (GOLDENDOODLE, Zombie POODLE, Sleeping POODLE), and TLS 1.3 with
PKCS#1 signatures. Those are tested against the fake servers in
`internal/tlsprobe` alone. ROBOT has its own lab, `../robot`.
