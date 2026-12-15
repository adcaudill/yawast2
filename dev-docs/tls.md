# yawast and TLS

What yawast checks in a TLS service, how, and how that compares with the
tools people use for it: the dedicated open-source testers (testssl.sh,
SSLyze, sslscan, nmap's scripts), the scanners that touch TLS along the way
(Nuclei, tlsx, Burp, ZAP), and the commercial and hosted ones (Qualys SSL
Labs, Tenable Nessus, Hardenize). `comparison.md` covers the web side; this
file goes deeper on TLS alone, and lists what to build next.

## Summary

TLS is where yawast is strongest relative to other DAST tools, and it holds
up against the dedicated testers too:

- **Level with testssl.sh and SSL Labs** on protocols, cipher suites, key
  exchange, certificates, and protocol features.
- **Ahead on vulnerabilities**: the only open-source tool here that tests
  TLS POODLE, the CBC padding-oracle family (GOLDENDOODLE, Zombie POODLE,
  Sleeping POODLE, CVE-2016-2107, CVE-2019-1559), ALPACA, and the TLS 1.3
  downgrade sentinel, beside Heartbleed, CCS injection, Ticketbleed, ROBOT,
  and Opossum. SSL Labs is the only other tool with the padding oracles.
- **Ahead on certificates' key hygiene**: ROCA, Debian's weak keys, distrusted
  CAs by distrust date (Symantec included), CA keys on P-256 that Chrome will
  distrust, and precertificates served by mistake. Each other tool has some;
  none has all.
- **Ahead on mail**: MTA-STS, TLS-RPT, and DANE (with DNSSEC), which only
  Hardenize also covers; testssl.sh's own documentation says they can't be
  tested from the server side.
- **Behind** on client simulation (which real clients can connect), a letter
  grade, BREACH, a real ECH handshake, a few STARTTLS protocols (MySQL, RDP,
  LMTP, NNTP, Sieve, IRC, MS-SQL), and more than two root stores.

## How yawast tests

- **Its own ClientHellos.** `internal/tlsprobe` builds and parses handshakes
  itself, from SSL 2.0 to TLS 1.3, so what's tested isn't limited to what
  Go's TLS library (or OpenSSL's build) supports: export, anonymous, NULL,
  RC4, DES, Camellia, and DSA suites, SSL 2.0, and compression are all
  offered and recognized. The suites, groups, and signature schemes come
  from IANA's registries (`internal/tlsprobe/data`: 454 suites, 105 groups,
  563 signature schemes). `tls.config` sends roughly 50 to 150 handshakes.
- **Completed handshakes where a test needs them** (renegotiation,
  resumption, early data, padding oracles): `tlsprobe` drives AES suites
  with RSA, DHE, or ECDHE key exchange itself.
- **Every certificate and address.** A server with both an RSA and an
  ECDSA certificate has both checked, and so does each address of a host
  behind DNS round robin. A chain no current library will complete a
  handshake for (SSL 3.0 only, a DSA certificate, DHE or Camellia suites
  alone) is read from the handshake itself (`test/labs/legacy-tls`).
- **Two root stores**: Mozilla's, with its distrust-after dates, by default,
  or the system's (`--trust-store system`). Incomplete chains are completed
  from the issuer's AIA URL, as browsers do.
- **Anywhere TLS runs**: `yawast scan` checks a site's TLS; `yawast tls`
  checks any other service, directly or after STARTTLS (`smtp`, `imap`,
  `pop3`, `ftp`, `ldap`, `xmpp`, `xmpp-server`, `postgres`); `yawast mail`
  checks every MX host of a domain.
- **Findings and observations.** A problem is a finding with a rule (71 in
  `internal/rules/catalog/tls.yaml`, with severity, CWE, and references); a
  fact is an observation: the protocols and suites in server order, the
  groups, DH parameters, each certificate with its key and signature, the
  revocation path, ALPN, resumption, the certificate served without SNI, and
  which of Mozilla's server-side TLS profiles (modern, intermediate, old)
  the configuration meets, with why it misses the stricter ones.
- **Directly, never through `--proxy`**, and safely: every vulnerability
  test is built to show the flaw without exploiting it (Heartbleed's
  request asks only for the probe's own bytes back).

## What yawast checks

### Protocols

| Rule | Severity | What |
|---|---|---|
| `tls.protocol.sslv2` | critical | SSL 2.0 accepted |
| `tls.protocol.sslv3` | high | SSL 3.0 accepted |
| `tls.protocol.deprecated` | medium | TLS 1.0 or 1.1 accepted |
| `tls.protocol.no-modern` | high | neither TLS 1.2 nor 1.3 |
| `tls.protocol.no-tls13` | low | no TLS 1.3 |
| `tls.protocol.no-downgrade-sentinel` | medium | TLS 1.3 server that doesn't set RFC 8446's downgrade sentinel when a client asks for less |
| `tls.protocol.intolerance` | low | ClientHello intolerance: GREASE values, a hello over 512 bytes (what post-quantum key shares need), an unknown future version |

### Cipher suites

| Rule | Severity | What |
|---|---|---|
| `tls.cipher.null-anon` | critical | NULL or anonymous suites |
| `tls.cipher.export` | high | export suites (FREAK) |
| `tls.cipher.des-rc2-idea` | high | DES, RC2, IDEA |
| `tls.cipher.rc4` | high | RC4 |
| `tls.cipher.3des` | medium | 3DES (SWEET32) |
| `tls.cipher.integrity-only` | high | TLS 1.3 integrity-only suites (RFC 9150) |
| `tls.cipher.no-forward-secrecy` | medium | suites without forward secrecy |
| `tls.cipher.cbc` | low | CBC suites in TLS 1.2 (LUCKY13's precondition; BEAST's with TLS 1.0) |
| `tls.cipher.no-aead` | medium | no AEAD suite in TLS 1.2 |
| `tls.cipher.ccm8` | low | truncated (8-byte) authentication tags |
| `tls.cipher.client-order` | info | the server follows the client's order |

### Key exchange and signatures

| Rule | Severity | What |
|---|---|---|
| `tls.dh.broken` | high | DH group under 1024 bits (Logjam) |
| `tls.dh.weak` | medium | DH group under 2048 bits |
| `tls.dh.known-prime` | low | a well-known DH prime under 2048 bits |
| `tls.dh.key-reuse` | medium | DH public value reused (Raccoon's precondition) |
| `tls.ecdh.key-reuse` | low | ECDHE public value reused |
| `tls.ecdh.weak-group` | medium | weak or deprecated curves |
| `tls.kx.no-post-quantum` | info | no post-quantum hybrid group (X25519MLKEM768 and others) |
| `tls.sigalg.md5`, `tls.sigalg.sha1` | medium, low | handshake signatures with MD5 or SHA-1 accepted |
| `tls.sigalg.tls13-pkcs1` | medium | RSA PKCS#1 v1.5 in a TLS 1.3 handshake |

### Certificates

| Rule | Severity | What |
|---|---|---|
| `tls.cert.expired`, `.not-yet-valid`, `.expiring` | high, high, low | dates |
| `tls.cert.hostname-mismatch`, `.no-san` | high | names |
| `tls.cert.untrusted` | high | not trusted by the store (Mozilla's, or the system's) |
| `tls.cert.distrusted-ca` | high | from a CA the store distrusts after a date (Symantec's old PKI named even with the system store) |
| `tls.cert.incomplete-chain`, `.chain-issues` | medium, info | missing intermediates (completed by AIA), order, extra certificates |
| `tls.cert.weak-key` | high | short RSA, DSA, or EC keys |
| `tls.cert.roca` | high | ROCA (CVE-2017-15361) |
| `tls.cert.debian-weak-key` | critical | Debian's broken OpenSSL (CVE-2008-0166), with Debian's lists given (GPL, not shipped) |
| `tls.cert.p256-ca` | medium | the chain's CA key on P-256, which Chrome distrusts from March 2027 |
| `tls.cert.signature-broken`, `.signature-weak` | critical, high | MD5 or MD2; SHA-1 |
| `tls.cert.validity-too-long` | low | over the CA/Browser Forum limit |
| `tls.cert.ct-missing` | medium | no SCTs (in the certificate, the handshake, or stapled OCSP) |
| `tls.cert.usage` | medium | not valid for TLS server authentication |
| `tls.cert.precertificate` | high | a CT precertificate served as the certificate |
| `tls.cert.no-revocation-info` | low | neither OCSP nor CRL |
| `tls.cert.revoked` | critical | revoked: stapled OCSP, then the CRL, then the OCSP responder (`tls.revocation`, which contacts the CA) |
| `tls.cert.must-staple`, `tls.ocsp.no-stapling` | high, info | Must-Staple without a stapled response; no stapling |

### Protocol features

| Rule | Severity | What |
|---|---|---|
| `tls.compression` | high | TLS compression (CRIME) |
| `tls.renegotiation.insecure`, `.client` | medium, low | no secure renegotiation (RFC 5746); client-initiated renegotiation |
| `tls.ems.missing` | low | no extended master secret |
| `tls.protocol.no-fallback-scsv` | low | TLS_FALLBACK_SCSV not honored |
| `tls.early-data` | low | TLS 1.3 0-RTT accepted |
| `tls.heartbeat` | info | heartbeat extension |
| `tls.npn` | info | NPN (ALPN, resumption by ID and ticket, and TLS 1.3 tickets are observations) |

### Vulnerabilities

| Rule | Severity | How it's tested |
|---|---|---|
| `tls.heartbleed` | critical | a heartbeat whose claimed length covers only the probe's own bytes |
| `tls.ccs-injection` | high | ChangeCipherSpec before the key exchange |
| `tls.ticketbleed` | high | resumption with a 1-byte session ID; 32 bytes echoed |
| `tls.robot` | high | well- and ill-formed RSA premaster secrets compared |
| `tls.cbc.poodle-tls` | high | CBC padding not checked (POODLE over TLS) |
| `tls.cbc.padding-oracle` | high | bad MAC, bad padding, and padding with no room for a MAC answered differently (GOLDENDOODLE, Zombie POODLE, Sleeping POODLE, CVE-2016-2107, CVE-2019-1559) |
| `tls.poodle` | high | SSL 3.0 with CBC suites |
| `tls.drown` | critical | SSL 2.0 enabled (this server; keys shared elsewhere aren't looked up) |
| `tls.alpaca` | info | an unknown ALPN protocol and server name accepted |
| `tls.opossum` | medium | RFC 2817 `Upgrade: TLS/1.0` answered on the HTTP port |

### DANE, mail, and the web around TLS

| Rule | What |
|---|---|
| `tls.dane.mismatch`, `.unsigned` | TLSA records that don't match the chain, or aren't signed (`tls.dane`) |
| `mail.no-transport-security`, `mail.mta-sts.*`, `mail.tls-rpt.*`, `mail.dane.unsigned` | inbound mail's MTA-STS policy (and its MX coverage), TLS-RPT, and DANE on each MX host |
| `mail.smtp.no-starttls`, `.starttls-failed`, `.auth-plaintext` | SMTP without (working) STARTTLS, or offering AUTH before it |
| `http.headers.hsts.*`, `http.hsts.not-preloaded` | HSTS missing, short, or without `includeSubDomains`; not on the preload list (opt-in) |
| `http.https.missing`, `.no-redirect`, `.api-redirect` | no HTTPS; HTTP not redirected; APIs redirecting instead of refusing |
| `dns.caa.missing`, `dns.ech.missing` | no CAA records; no ECH configuration in the HTTPS record |

## Comparison

Read from each tool's source or documentation on 2026-12-15 (see
[Sources](#sources)). ✅ checks for it; 🟡 partly (the note says how); ❌
doesn't; ? not confirmed either way from public documentation. **Next** is
yawast's to-do, as in `comparison.md`: P1 to P3, effort S to L.

Columns: **tS** testssl.sh, **SY** SSLyze, **SS** sslscan, **NM** nmap's NSE
scripts, **NU** Nuclei's templates, **SL** Qualys SSL Labs, **NE** Tenable
Nessus, **HZ** Hardenize (Red Sift). tlsx, Burp, and ZAP are summarized
[below](#the-others); none is a TLS configuration tester.

### Protocols and cipher suites

| Check | yawast | tS | SY | SS | NM | NU | SL | NE | HZ | Next |
|---|---|---|---|---|---|---|---|---|---|---|
| SSL 2.0 to TLS 1.3 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| Every suite, per protocol | ✅ | ✅ | ✅ | ✅ | ✅ | 🟡 fixed weak lists | ✅ | ✅ | ✅ | – |
| Server's order | ✅ per protocol | ✅ | ❌ | 🟡 first only | ✅ | ❌ | ✅ | ? | ✅ | – |
| NULL, anonymous, export, RC4, DES, 3DES | ✅ | ✅ | 🟡 listed, judged only against a profile | ✅ | ✅ | 🟡 | ✅ | ✅ | ✅ | – |
| CBC, no forward secrecy, no AEAD | ✅ | ✅ (AEAD 🟡) | 🟡 | 🟡 | 🟡 | ❌ | ✅ | 🟡 | ✅ | – |
| Integrity-only TLS 1.3 suites, CCM_8 | ✅ | ? | ❌ | ❌ | ❌ | ❌ | ? | ? | ? | – |
| Against Mozilla's profiles | ✅ observation | ❌ | ✅ exit code (`--tls_config`) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| QUIC / HTTP/3 offered | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | P3 S: from `Alt-Svc` and the HTTPS record, observed |

### Key exchange and signatures

| Check | yawast | tS | SY | SS | NM | NU | SL | NE | HZ | Next |
|---|---|---|---|---|---|---|---|---|---|---|
| DH size (Logjam) | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | 🟡 | – |
| Well-known DH primes | ✅ | ✅ | ❌ | ❌ | ✅ | ❌ | ✅ | ? | ? | – |
| DH and ECDH key reuse | ✅ both | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ both | ? | ? | – |
| Groups enumerated, weak curves | ✅ | ✅ | ✅ | ✅ | 🟡 negotiated only | ❌ | ✅ | ✅ | ✅ | – |
| Post-quantum hybrids | ✅ | ✅ | ✅ | ✅ | 🟡 | ❌ | ? | ✅ | ✅ | – |
| Handshake signature algorithms (MD5, SHA-1; PKCS#1 in TLS 1.3) | ✅ | ✅ | ❌ | ✅ | ❌ | ❌ | ? | ❌ | ? | – |

### Certificates

| Check | yawast | tS | SY | SS | NM | NU | SL | NE | HZ | Next |
|---|---|---|---|---|---|---|---|---|---|---|
| Dates, host name, self-signed | ✅ | ✅ | ✅ | 🟡 | 🟡 | ✅ | ✅ | ✅ | ✅ | – |
| Root stores | 🟡 Mozilla (with distrust dates) or the system's | ✅ 5 | ✅ 6 | 🟡 OpenSSL's | ❌ | ✅ | ✅ 5 | ✅ | ✅ 4 | P3 S: Apple, Microsoft, Android, Java, reported per store |
| Incomplete chain, AIA completion | ✅ | ✅ | 🟡 order only | ❌ | ❌ | ❌ | ✅ | ✅ | ✅ | – |
| Weak key, weak signature | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | – |
| ROCA | ✅ | ❌ | ❌ | ❌ | ✅ | ❌ | ? | ✅ | ? | – |
| Debian weak keys | 🟡 Debian's lists, given | ❌ | ❌ | ❌ | 🟡 a list loaded | ❌ | ✅ | ✅ | ? | – (the lists are GPL) |
| Known-compromised keys (pwnedkeys) | ❌ | ✅ | ❌ | ❌ | 🟡 | ❌ | ? | ✅ | ? | P3 S: pwnedkeys.com, opt-in (it's a lookup) |
| Distrusted CAs | ✅ by distrust date, Symantec named | ❌ | ✅ Symantec | ❌ | ❌ | 🟡 one CA | ✅ | ✅ | ? | – |
| P-256 CA keys Chrome will distrust; precertificates served | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | ? | ? | – |
| Revocation (stapled OCSP, CRL, OCSP) | ✅ all three | ✅ (`--phone-out`) | 🟡 stapled | 🟡 stapled | ❌ | ✅ | ✅ | 🟡 | ✅ | – |
| CT (SCTs), Must-Staple | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | ✅ | ? | ✅ (Apple's and Chrome's policies) | P3 S: SCT count against Chrome's and Apple's policies |
| RSA and ECDSA certificates both | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | ✅ | ? | ✅ | – |
| Validity over 398 days | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | ? | ✅ | ? | – |
| CAA | ✅ (DNS check) | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ | ✅ | – |
| Certificate without SNI | 🟡 observed | 🟡 | 🟡 | ❌ | ❌ | ❌ | ✅ "SNI required" | ? | ? | – |
| EV, wildcard | ❌ | ✅ | ✅ EV | ❌ | ❌ | 🟡 wildcard | ✅ | ? | ✅ | – (informational) |

### Vulnerabilities

| Check | yawast | tS | SY | SS | NM | NU | SL | NE | HZ | Next |
|---|---|---|---|---|---|---|---|---|---|---|
| Heartbleed | ✅ | ✅ | ✅ | ✅ | ✅ | 🟡 needs `-code` | ✅ | ✅ | ? | – |
| CCS injection | ✅ | ✅ | ✅ | ❌ | ✅ | ❌ | ✅ | ✅ | ? | – |
| Ticketbleed | ✅ | ✅ | ❌ | ❌ | ✅ | ❌ | ✅ | ✅ | ? | – |
| ROBOT | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | ✅ | ✅ | ? | – |
| POODLE (SSL 3.0) | ✅ | ✅ | 🟡 | 🟡 | ✅ | ❌ | ✅ | ✅ | ? | – |
| POODLE (TLS) | ✅ | ❌ (a stub) | ❌ | ❌ | ❌ | ❌ | ✅ | ✅ | ? | – |
| Padding oracles (GOLDENDOODLE, Zombie and Sleeping POODLE, CVE-2016-2107) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | 🟡 | ? | – |
| CRIME (TLS compression) | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ? | – |
| BREACH (HTTP compression with secrets) | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | ? | P2 S: compressed responses that reflect input beside a secret (a CSRF token, the session) |
| BEAST, LUCKY13, SWEET32, FREAK, Logjam | 🟡 by their preconditions (TLS 1.0 and CBC, CBC, 3DES, export, weak DH), not by name | ✅ (LUCKY13 🟡) | 🟡 | 🟡 | 🟡 | ❌ | ✅ | ✅ | ? | P3 S: name them in the findings |
| DROWN | 🟡 this server's SSL 2.0 | 🟡 + a Censys link | 🟡 | 🟡 | ✅ | 🟡 | ✅ | ✅ | ? | P3 M: the key's other hosts (CT, or given addresses) |
| Raccoon | ✅ by DH key reuse | ❌ | ❌ | ❌ | ❌ | ❌ | 🟡 DH reuse | ❌ | ? | – |
| ALPACA | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | – |
| Opossum | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | ? | – |
| Winshock (MS14-066) | ❌ | 🟡 experimental | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | P3 S |
| STARTTLS command injection (CVE-2011-0411) | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | ? | P3 S |
| TLS 1.3 downgrade sentinel | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | ? | ? | – |

### Protocol features

| Check | yawast | tS | SY | SS | NM | NU | SL | NE | HZ | Next |
|---|---|---|---|---|---|---|---|---|---|---|
| Secure and client-initiated renegotiation | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ✅ | 🟡 | ? | – |
| Fallback SCSV | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ✅ | ? | ? | – |
| Extended master secret | ✅ | 🟡 listed | ✅ | ❌ | ❌ | ❌ | ? | ? | ? | – |
| OCSP stapling | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ✅ | ? | ? | – |
| Resumption (IDs, tickets), 0-RTT | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | ✅ | 🟡 | ? | – |
| ALPN, NPN, heartbeat | ✅ | ✅ | 🟡 | ❌ | ✅ | ❌ | ✅ | 🟡 | ? | – |
| Intolerance (GREASE, size, future version) | ✅ | ✅ (more cases: >128 suites, an empty last extension) | 🟡 | ❌ | ❌ | ❌ | ✅ | ? | ? | P3 S: testssl.sh's further cases |
| ECH | 🟡 configuration in DNS | 🟡 DNS decoded | ✅ a real ECH handshake | ❌ | ❌ | ❌ | ? | ? | ? | P3 M: an ECH handshake, retry configs |
| HSTS, preload | ✅ (preload opt-in) | ✅ | 🟡 | ❌ | 🟡 | 🟡 | ✅ | 🟡 | ✅ | – |
| Client simulation (which real clients connect, with what) | ❌ | ✅ 177 profiles | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ | ❌ | **P2 M**: the protocol, suite, and group each of a set of current and older clients would negotiate, from the enumeration already made (no extra handshakes) |

### Beyond HTTPS

| Check | yawast | tS | SY | SS | NM | NU | SL | NE | HZ | Next |
|---|---|---|---|---|---|---|---|---|---|---|
| STARTTLS | ✅ SMTP, IMAP, POP3, FTP, LDAP, XMPP (client and server), PostgreSQL | ✅ also LMTP, NNTP, Sieve, MySQL, telnet | ✅ also RDP | ✅ also IRC, MySQL, RDP | ✅ also NNTP, LMTP, MySQL, VNC, MS-SQL | ❌ | ❌ | ✅ | 🟡 SMTP | P3 S each: MySQL, RDP, LMTP, NNTP, Sieve, MS-SQL |
| Every MX host of a domain | ✅ `yawast mail` | ✅ `--mx` | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | – |
| DANE (TLSA, DNSSEC) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | ✅ | – |
| MTA-STS, TLS-RPT | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | ✅ | – |

### Output and use

| Check | yawast | tS | SY | SS | NM | NU | SL | NE | HZ | Next |
|---|---|---|---|---|---|---|---|---|---|---|
| Letter grade | ❌ (Mozilla's profiles instead) | ✅ SSL Labs' guide, "not complete" | ❌ | ❌ | 🟡 per suite | ❌ | ✅ the reference | ❌ | ❌ | **P2 S**: a grade by SSL Labs' published guide (2009r), with its caps named, beside the profile |
| Findings with severity and remediation | ✅ rule pages | 🟡 severities | ❌ | ❌ | ❌ | ✅ | 🟡 | ✅ | ✅ | – |
| JSON, SARIF, JUnit, HTML, baselines | ✅ | 🟡 JSON, CSV, HTML | 🟡 JSON | 🟡 XML | 🟡 XML | ✅ | 🟡 API JSON | ✅ | – | – |
| Compliance framing | ✅ PCI DSS, OWASP ASVS | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ | – |
| Many targets in one run | 🟡 MX hosts and round-robin addresses; otherwise one target | ✅ | ✅ | ✅ | ✅ | ✅ | 🟡 API limits | ✅ | ✅ | P3 S: a list of targets for `yawast tls` |
| Fingerprints (JARM, JA3S), server clock, client CAs, private addresses in certificates | ❌ | ❌ | ❌ | 🟡 client CAs | 🟡 clock, private addresses | 🟡 C2 and product certificates | ❌ | ? | ❌ | – (discovery, not assessment) |

### The others

- **tlsx** (ProjectDiscovery) is for discovery at scale: protocols, suites
  (classified weak, insecure, or secure), certificate basics (expired,
  self-signed, mismatched, wildcard, untrusted, revoked), JARM and JA3S, and
  certificates streamed from CT logs. No key exchange, feature, or
  vulnerability testing.
- **Nuclei**'s 41 `ssl/` templates are 16 generic ones (versions, weak
  suites, certificate basics) and 25 that fingerprint products and C2
  servers by their certificates; Heartbleed is a separate code template.
- **Burp** has six TLS-related issue types (a certificate issue, unencrypted
  communications, HSTS, mixed content, the Secure cookie flag, cleartext
  passwords), and no protocol, suite, or vulnerability testing.
- **ZAP** reports HSTS, mixed content, and Heartbleed (active, and passively
  from banners); suites and certificates only through an alpha add-on
  (httpsInfo, using DeepViolet).

## Gaps, in order

1. **Client simulation** (P2 M). Which current and older clients (browsers,
   Java, Android, OpenSSL, curl) can connect, and with what protocol, suite,
   and group, computed from the enumeration `tls.config` already makes. It
   answers the question asked whenever a configuration is tightened: who
   breaks?
2. **A grade** (P2 S). SSL Labs' rating guide is published (2009r); a grade
   with its caps named (T for trust, the protocol and key caps), beside the
   Mozilla profile, gives the one-line answer people expect.
3. **BREACH** (P2 S). Responses compressed with gzip or Brotli that reflect
   request input in the same body as a secret.
4. **More STARTTLS protocols** (P3 S each): MySQL, RDP, LMTP, NNTP, Sieve,
   MS-SQL.
5. **More root stores** (P3 S): Apple, Microsoft, Android, and Java, each
   reported, so a chain trusted by one platform and not another shows.
6. **ECH handshake** (P3 M): a real handshake with the DNS configuration,
   and the server's retry configurations, as SSLyze does.
7. **Smaller** (P3 S): name BEAST, LUCKY13, SWEET32, FREAK, and Logjam in the
   findings whose preconditions they are; testssl.sh's further intolerance
   cases; QUIC/HTTP3 observed; pwnedkeys (opt-in); CT policy compliance
   (SCT counts for Chrome and Apple); Winshock; STARTTLS injection
   (CVE-2011-0411); a target list for `yawast tls`.
8. **DROWN across hosts** (P3 M): the same key on other servers with SSL 2.0,
   from CT or given addresses.

Not planned: fingerprinting (JARM, JA3S) and C2 certificate detection,
which serve discovery rather than assessing a server; EV and wildcard
flags, which are informational.

## Sources

Read on 2026-12-15:

- testssl.sh at commit `d5cc616` (3.3dev): `testssl.sh`, `etc/`
  (client simulation, common primes, root stores), `doc/testssl.1.md` (its
  list of what it doesn't test).
- SSLyze at commit `c58ca56` (7.0.1): `sslyze/plugins/`,
  `trust_stores/`, `tls_config_checker/`.
- sslscan at commit `411739a` (2.2.4): `sslscan.c`, the README.
- nmap at commit `049fc8a` (7.993SVN): `scripts/ssl-*`, `tls-*`,
  `sslv2-drown`, `rsa-vuln-roca`, `nselib/sslcert.lua`.
- tlsx at commit `7ecaded` (1.5.0); `nuclei-templates` at commit `c57c4bb`
  (`ssl/`, `code/cves/2014/CVE-2014-0160.yaml`).
- Qualys SSL Labs: the API documentation (v3 and v4) and the SSL Server
  Rating Guide (2009r, 2025-05-16), <https://github.com/ssllabs>.
- Tenable Nessus: plugin pages at <https://www.tenable.com/plugins> (TLS
  checks sit in the General, Service detection, and Misc. families; plugin
  IDs where cited in the research notes).
- Burp: issue pages at <https://portswigger.net/kb/issues>.
- Hardenize (Red Sift): a public report, <https://www.hardenize.com/report/hardenize.com>.
- ZAP: <https://www.zaproxy.org/docs/alerts/> and the httpsInfo add-on in
  `zap-extensions` at commit `c7419e8`.

yawast's own: `checks/tls/`, `internal/tlsprobe/`, `internal/tlsx/`,
`internal/rules/catalog/tls.yaml`, and `docs/tls.md`. Keep this file current
as TLS checks land, as with `comparison.md`.
