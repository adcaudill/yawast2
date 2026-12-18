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
- **Behind** only at the edges: IRC over STARTTLS, and Winshock, which
  can't be tested without risking the server.
- **More precise**: cross-checked against testssl.sh on the same hosts
  (below), yawast reports fewer conditional issues as if they were
  exploitable, and its results don't vary from run to run on a flaky
  network path.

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
| `tls.cipher.rc4` | high | RC4 that a simulated client would negotiate (named) |
| `tls.cipher.rc4.fallback` | low | RC4 accepted, but no simulated client would negotiate it |
| `tls.cipher.3des` | medium | 3DES (SWEET32) that a simulated client would negotiate (named) |
| `tls.cipher.3des.fallback` | low | 3DES accepted, but no simulated client would negotiate it |
| `tls.cipher.integrity-only` | high | TLS 1.3 integrity-only suites (RFC 9150) |
| `tls.cipher.no-forward-secrecy` | medium | suites without forward secrecy that a simulated client would negotiate (named) |
| `tls.cipher.no-forward-secrecy.fallback` | low | suites without forward secrecy accepted, but no simulated client would negotiate them |
| `tls.cipher.cbc` | low | CBC suites in TLS 1.2 (LUCKY13's precondition; BEAST's with TLS 1.0) |
| `tls.cipher.no-aead` | medium | no AEAD suite in TLS 1.2 |
| `tls.cipher.ccm8` | low | truncated (8-byte) authentication tags |
| `tls.cipher.client-order` | info | the server follows the client's order |

### Key exchange and signatures

| Rule | Severity | What |
|---|---|---|
| `tls.dh.broken` | high | DH group under 1024 bits (Logjam) |
| `tls.dh.weak` | medium | DH group under 2048 bits |
| `tls.dh.known-prime` | low | a well-known DH prime under 2048 bits: RFC 2409's, 3526's, and 7919's groups, and nginx's built-in default |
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
| QUIC / HTTP/3 offered | 🟡 the HTTPS record's `alpn` (h3), observed (`dns.record`) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | P3 S: `Alt-Svc` too |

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
| Root stores | ✅ Mozilla (with distrust dates), Apple, Chrome, and Microsoft (from the CCADB), Android (AOSP's), and Java (Temurin's cacerts), each reported (`tls.trust`), or the system's | ✅ 5 | ✅ 6 | 🟡 OpenSSL's | ❌ | ✅ | ✅ 5 | ✅ | ✅ 4 | – |
| Incomplete chain, AIA completion | ✅ | ✅ | 🟡 order only | ❌ | ❌ | ❌ | ✅ | ✅ | ✅ | – |
| Weak key, weak signature | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | – |
| ROCA | ✅ | ❌ | ❌ | ❌ | ✅ | ❌ | ? | ✅ | ? | – |
| Debian weak keys | 🟡 Debian's lists, given | ❌ | ❌ | ❌ | 🟡 a list loaded | ❌ | ✅ | ✅ | ? | – (the lists are GPL) |
| Known-compromised keys (pwnedkeys) | ❌ | ✅ | ❌ | ❌ | 🟡 | ❌ | ? | ✅ | ? | P3 S: pwnedkeys.com, opt-in (it's a lookup) |
| Distrusted CAs | ✅ by distrust date, Symantec named | ❌ | ✅ Symantec | ❌ | ❌ | 🟡 one CA | ✅ | ✅ | ? | – |
| P-256 CA keys Chrome will distrust; precertificates served | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | ? | ? | – |
| Revocation (stapled OCSP, CRL, OCSP) | ✅ all three | ✅ (`--phone-out`) | 🟡 stapled | 🟡 stapled | ❌ | ✅ | ✅ | 🟡 | ✅ | – |
| CT (SCTs), Must-Staple | ✅ SCTs counted against the certificate's lifetime, as Chrome's and Apple's policies ask | ✅ | ✅ | ❌ | ❌ | ❌ | ✅ | ? | ✅ (Apple's and Chrome's policies) | P3 S: distinct log operators and log states, from Chrome's and Apple's log lists |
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
| BREACH (HTTP compression with secrets) | ✅ a compressed page holding an anti-forgery token and echoing a query parameter (`http.breach`, `test/labs/breach`) | 🟡 compression alone | ❌ | ❌ | ❌ | ❌ | ❌ | ? | ? | – |
| BEAST, LUCKY13, SWEET32, FREAK, Logjam | ✅ by their preconditions (TLS 1.0 and CBC, CBC, 3DES, export, weak DH), each named in the finding | ✅ (LUCKY13 🟡) | 🟡 | 🟡 | 🟡 | ❌ | ✅ | ✅ | ? | – |
| DROWN | 🟡 this server's SSL 2.0 | 🟡 + a Censys link | 🟡 | 🟡 | ✅ | 🟡 | ✅ | ✅ | ? | P3 M: the key's other hosts (CT, or given addresses) |
| Raccoon | ✅ by DH key reuse | ❌ | ❌ | ❌ | ❌ | ❌ | 🟡 DH reuse | ❌ | ? | – |
| ALPACA | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | – |
| Opossum | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | ? | – |
| ALPACA across the host's services | ✅ the host's FTP and mail services with a certificate trusted for the site and no ALPN enforcement (`tls.alpaca.cross-service`) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Winshock (MS14-066) | ❌ | 🟡 experimental | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | P3 S |
| STARTTLS command injection (CVE-2011-0411) | ✅ SMTP, LMTP, IMAP, POP3, FTP, NNTP, ManageSieve (`tls.starttls.injection`) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | ? | – |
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
| Intolerance (GREASE, size, future version, >128 suites, an empty last extension, F5's 256 to 511 bytes) | ✅ (and every other ClientHello padded past F5's range) | ✅ | 🟡 | ❌ | ❌ | ❌ | ✅ | ? | ? | – |
| ECH | ✅ the configuration in DNS, and a real handshake with it (`tls.ech`, `tls.ech.rejected`) | 🟡 DNS decoded | ✅ a real ECH handshake | ❌ | ❌ | ❌ | ? | ? | ? | – |
| HSTS, preload | ✅ (preload opt-in) | ✅ | 🟡 | ❌ | 🟡 | 🟡 | ✅ | 🟡 | ✅ | – |
| Client simulation (which real clients connect, with what) | ✅ the real clients' ClientHellos, captured weekly on Linux, macOS, and Windows (`update-tls-clients.yml`), checked against their real handshakes (`tls.clients`) | ✅ 177 profiles | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ | ❌ | P3 S: Android, which no runner has |

### Beyond HTTPS

| Check | yawast | tS | SY | SS | NM | NU | SL | NE | HZ | Next |
|---|---|---|---|---|---|---|---|---|---|---|
| STARTTLS | ✅ SMTP, LMTP, IMAP, POP3, FTP, NNTP, ManageSieve, LDAP, XMPP (client and server), PostgreSQL, MySQL, RDP, MS-SQL (TLS inside TDS) | ✅ also LMTP, NNTP, Sieve, MySQL, telnet | ✅ also RDP | ✅ also IRC, MySQL, RDP | ✅ also NNTP, LMTP, MySQL, VNC, MS-SQL | ❌ | ❌ | ✅ | 🟡 SMTP | – |
| Every MX host of a domain | ✅ `yawast mail` | ✅ `--mx` | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | – |
| DANE (TLSA, DNSSEC) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | ✅ | – |
| MTA-STS, TLS-RPT | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ? | ✅ | – |

### Output and use

| Check | yawast | tS | SY | SS | NM | NU | SL | NE | HZ | Next |
|---|---|---|---|---|---|---|---|---|---|---|
| Remediation with client impact | ✅ the smallest hardened configuration, each step simulated against the captured clients (who loses access, who gains), with nginx, Apache, or HAProxy configuration (`tls.remediation`) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ generic advice | 🟡 generic | ❌ | – |
| CT watch: issuers, names, CAA mismatches | ✅ `--ct-watch` (Cert Spotter): unexpired certificates by issuer and the names they cover (`tls.ct`), and those from a CA the governing CAA records don't allow (`tls.ct.caa-violation`), firm when recent | ❌ | ❌ | ❌ | ❌ | 🟡 tlsx streams CT | ❌ | ❌ | ✅ monitoring | – |
| What will break, and when | ✅ `tls.calendar`: expiry, CA certificates that expire first, the CA/Browser Forum's lifetime steps against this certificate's, Chrome's P-256 distrust, Mozilla distrust dates to come (`tls.cert.ca-distrust-upcoming`) | 🟡 expiry | 🟡 expiry | 🟡 expiry | 🟡 expiry | ❌ | 🟡 expiry | 🟡 expiry | 🟡 expiry, monitoring | – |
| Session ticket key rotation and sharing | ✅ the key name (`tls.ticket-key`), shared across addresses, and unrotated against `--baseline` (`tls.ticket.key-not-rotated`) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Letter grade | ✅ SSL Labs' guide (2009r), with the score and the caps named (`tls.grade`), beside Mozilla's profiles | ✅ SSL Labs' guide, "not complete" | ❌ | ❌ | 🟡 per suite | ❌ | ✅ the reference | ❌ | ❌ | – |
| Findings with severity and remediation | ✅ rule pages | 🟡 severities | ❌ | ❌ | ❌ | ✅ | 🟡 | ✅ | ✅ | – |
| JSON, SARIF, JUnit, HTML, baselines | ✅ | 🟡 JSON, CSV, HTML | 🟡 JSON | 🟡 XML | 🟡 XML | ✅ | 🟡 API JSON | ✅ | – | – |
| Compliance framing | ✅ PCI DSS, OWASP ASVS | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ | – |
| The application's other hosts | ✅ `--tls-hosts all`: every first-party host the crawl finds, with differing configurations reported (`tls.hosts.inconsistent`); third parties listed, not scanned | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | 🟡 per domain, not per application | – |
| Many targets in one run | ✅ `yawast tls` takes several targets or a file of them (a report per target with `--output-dir`), beside MX hosts and round-robin addresses | ✅ | ✅ | ✅ | ✅ | ✅ | 🟡 API limits | ✅ | ✅ | – |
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

## How each detection is validated

Fake servers in `internal/tlsprobe` share yawast's own idea of each flaw,
so the vulnerability probes are also run against real vulnerable releases
beside the release that fixed each, in labs whose `validate.py` (or
`findings.py`) runs every case three times:

| Detection | Real implementation (lab) |
|---|---|
| Heartbleed | OpenSSL 1.0.1f, against 1.0.1g and later (`tls-vulns`) |
| CCS injection | OpenSSL 1.0.1f and g, against 1.0.1h (`tls-vulns`) |
| ROBOT | Erlang/OTP 20.1.6, against 20.1.7 and OpenSSL, directly and over a dropping path (`robot`) |
| CBC padding oracle (CVE-2016-2107, named) | OpenSSL 1.0.1f, g, h, and 1.0.2g with AES-NI, against 1.0.1u and 1.0.2h (`tls-vulns`) |
| Opossum | Apache httpd 2.4.63, against 2.4.64 (`tls-vulns`) |
| Insecure renegotiation | OpenSSL 0.9.8k, against 1.0.1u (`tls-vulns`) |
| SSL 2.0, DROWN, SSL 3.0, POODLE, compression, fallback SCSV, heartbeat, NPN, client renegotiation | OpenSSL 1.0.1f, against 1.0.1h and u (`tls-vulns`) |
| Weak ECDH group | OpenSSL 1.0.1f on secp160r1 (`tls-vulns`) |
| RC4, 3DES (fallback or negotiated), weak and shared DH primes, intolerance over a flaky path | OpenSSL 1.0.1f, nginx 1.10, a dropping proxy (`legacy-tls`) |
| Export suites (FREAK, Logjam) | OpenSSL 1.0.1f (`legacy-tls`) |
| Client simulation | the real clients' handshakes on five servers (`tls-clients`) |
| Remediation plan | applied to a real nginx and rescanned (`tls-remediation`) |
| Session ticket keys | nginx with a key file (the name matches its first 16 bytes) and with its own key, against a backdated baseline (`tls-ticket-keys`); the key name was also read on Google, Cloudflare, Wikipedia, and Microsoft, and "varies" on GitHub and Amazon |
| The application's other hosts | four nginx hosts under `localtest.me`, two configured differently, and a third party (`tls-hosts`) |
| STARTTLS | Dovecot, INN, xrdp, MySQL (`starttls`); SQL Server 2022, against nmap's reading (`mssql`) |
| STARTTLS command injection | Postfix 2.7.2, against 2.7.3 (`starttls-injection`); Dovecot's refusal (`starttls`) |
| STARTTLS protocol detection | Postfix (`starttls-injection`); Dovecot LMTP and ManageSieve, INN, MySQL (`starttls`), on nonstandard ports |
| ALPACA across services | Pure-FTPd (reported), vsftpd 3.0.5 (ALPN enforced), and another name's certificate (`tls-alpaca`) |
| Early data, EMS, resumption, client renegotiation | a local OpenSSL 3 `s_server`, in the unit tests |

`.github/workflows/tls-labs.yml` runs the TLS labs' validations
(`tls-vulns`, `robot`, `legacy-tls`, `starttls-injection`, `mssql`,
`mtls`, `tls-alpaca`, `tls-remediation`, `tls-ticket-keys`, `tls-hosts`)
on changes to the TLS code or those labs, and weekly. Only TLS: the other
labs are run by hand, each with its `validate.py`.

Fake servers only, as no freely runnable vulnerable software exists (the
intolerance cases are also checked not to misfire on nine live sites):
intolerance of 256 to 511 bytes (F5), of more than 128 suites, and of an
empty last extension;
Ticketbleed (F5 BIG-IP), POODLE-TLS, GOLDENDOODLE, Zombie and Sleeping
POODLE, CVE-2019-1559, TLS 1.3 PKCS#1 signatures, a missing downgrade
sentinel, and MD5 handshake signatures (OpenSSL 1.0.1f, offered only MD5,
signs with SHA-1). Certificate rules read the certificate's bytes, so
generated certificates test them.

Building the labs found that Heartbleed went unreported on real OpenSSL
1.0.1f: during the handshake OpenSSL holds a heartbeat response under 4 KiB
in a write buffer it never flushed. The probe now sends 4 KiB (still echoed
back alone), and the fake server holds small responses the same way.

## Cross-check with testssl.sh

On 2026-12-15, testssl.sh 3.2 (its Docker image) and yawast scanned the
same hosts: badssl.com, its rc4, 3des, dh1024, hsts, expired, and TLS 1.0
hosts, and www.ssllabs.com. Where they differed, OpenSSL 1.0.1 (in
Docker) or repeated runs settled which was right.

- **Grades.** www.ssllabs.com is A+ in both, and the TLS 1.0 host C in
  both. Elsewhere testssl.sh's grade rested on less: its image's OpenSSL
  couldn't connect to the RC4 and 3DES hosts at all (no grade), and on
  badssl.com it saw only TLS 1.2 (A-) where OpenSSL 1.0.1 negotiates TLS
  1.0, 1.1, and 3DES (yawast's C, capped by SWEET32 as SSL Labs caps it).
  yawast's key exchange score counts a 1024-bit DH group as SSL Labs'
  guide does (80), where testssl.sh gave 90.
- **ROBOT.** testssl.sh reported badssl.com and hsts.badssl.com
  vulnerable on one run and failed with script errors on the next;
  yawast's check said not vulnerable on all six runs. `test/labs/robot`
  settles the check itself: Erlang/OTP 20.1.6 has a strong oracle on
  every run, its fix (20.1.7) and OpenSSL none, and so too behind a
  proxy that drops connections, where the probe had given up before
  retrying drops ahead of the ServerHelloDone.
- **BREACH.** testssl.sh reports "potentially vulnerable" for any
  compressed response; yawast's `http.breach` needs a secret and a
  reflection in the same compressed body, and didn't report these hosts.
- **Intermittent drops.** badssl.com's network path drops some
  connections without a word, large ClientHellos more often. yawast read
  one such drop as intolerance of a large ClientHello, and once as TLS 1.2
  not offered (a false "no TLS 1.2"). A silent close is now tried twice
  more before it's believed (an alert is believed at once), and
  intolerance needs every one of three tries to fail while the plain
  ClientHello works between them. With that, five runs against dh1024 and
  six across the other hosts agreed.
- **Shared DH primes.** testssl.sh named nginx's built-in 1024-bit prime
  on the TLS 1.0 host; yawast now does too (`tls.dh.known-prime`).
- **Conditional weaknesses.** SWEET32 and the RC4 attacks need the
  victim's own client to choose the suite: the Finished messages stop an
  attacker forcing it. 3DES and RC4 a server accepts but no simulated
  client would negotiate (badssl.com: AES first) are now the low
  `…fallback` rules; where clients would (3des.badssl.com: Safari's stack
  and OpenSSL 1.0.1), the full rule names them.

Each of these cases is reproduced in `test/labs/legacy-tls` (ports
9481–9487), so they don't depend on badssl.com staying as it is:
`findings.py` checks them, and fails on the build before these fixes,
including the flaky path's false intolerance and lost TLS 1.2.

## Gaps, in order

1. ~~**Client simulation**~~ (done: `tls.clients`, captured weekly; Android
   still to come).
2. ~~**A grade**~~ (done: `tls.grade`).
3. ~~**BREACH**~~ (done: `http.breach`).
4. ~~**More STARTTLS protocols**~~ (done: LMTP, NNTP, ManageSieve, MySQL,
   RDP, and MS-SQL, whose TLS runs inside TDS packets).
5. ~~**More root stores**~~ (done: Apple, Chrome, Microsoft, Android, and
   Java beside Mozilla, refreshed weekly by `update-data.yml`).
6. ~~**ECH handshake**~~ (done: `tls.ech`).
7. **Smaller** (P3 S): ~~name BEAST, LUCKY13, SWEET32, FREAK, and Logjam in
   the findings whose preconditions they are~~ (done); ~~testssl.sh's further
   intolerance cases~~ (done); ~~QUIC/HTTP3 observed~~ (the HTTPS record's
   `alpn`, in `dns.record`); ~~STARTTLS injection (CVE-2011-0411)~~ (done:
   `tls.starttls.injection`); ~~a target list for `yawast tls`~~ (done);
   pwnedkeys (opt-in: it sends fingerprints to a third party); CT policy's
   distinct log operators (counts by lifetime are done). Winshock isn't
   planned: no test is safe for the server.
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
