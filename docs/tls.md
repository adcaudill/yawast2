---
layout: doc
title: TLS services
permalink: /tls/
description: Check the TLS configuration of HTTPS sites and any other TLS service, including STARTTLS.
lede: yawast checks certificates, protocols, cipher suites, key exchange, protocol features, and implementation vulnerabilities, using its own ClientHellos rather than a TLS library's defaults.
redirect_from:
  - /openssl/
---

`yawast scan` checks a website's TLS as part of the scan. `yawast tls` checks any other TLS service:

```sh
yawast tls mail.example.com:993                    # direct TLS on any port
yawast tls mx1.example.com --starttls smtp         # STARTTLS (port defaults to the protocol's)
yawast tls db.example.com --starttls postgres
```

STARTTLS works for `smtp`, `lmtp`, `imap`, `pop3`, `ftp`, `nntp`, `sieve` (ManageSieve), `ldap`, `xmpp`, `xmpp-server`, `postgres`, `mysql`, `rdp`, and `mssql` (SQL Server, whose TLS runs inside its TDS packets). For the line-based protocols, yawast also checks for STARTTLS command injection (CVE-2011-0411).

Without `--starttls`, yawast works out the protocol from the service's greeting, or from the port for services that wait for the client (LDAP, XMPP, PostgreSQL, RDP, MS-SQL), and says what it found.

Several targets can be given, or a file of them with `--targets` (one per line, `#` comments): `yawast tls mx1.example.com mx2.example.com --starttls smtp`. Text, Markdown, and JSON Lines reports follow one another; for JSON, SARIF, JUnit, or HTML, `--output-dir` writes a report per target. For SMTP, `yawast tls` also checks the mail domain's transport security (MTA-STS, TLS-RPT, DANE) and the SMTP service. [`yawast mail`](/mail/) checks every MX host of a domain at once.

## What it checks

- **A remediation plan.** The smallest set of changes that fixes the configuration findings, step by step, each simulated against real clients' handshakes: what it fixes, which clients would lose access, and which get a better connection. When the server software is known (nginx, Apache, HAProxy), the configuration to paste in.
- **A certificate calendar.** What will change for the certificate, and when: its expiry, the CA/Browser Forum's shrinking lifetimes (to 47 days by 2029) against its own, Chrome's P-256 CA distrust, and distrust dates set for its root, which would make its next renewal fail.
- **Session ticket keys.** The name of the key that encrypts the server's session tickets, and which of its addresses share it; with `--baseline`, a key that hasn't been rotated in a day or more, which would let its theft decrypt recorded resumed sessions.
- **The application's other hosts** (`--tls-hosts all`). The TLS checks run on every host the application itself uses (API, asset, and login hosts in the target's domain, found by crawling), and hosts configured differently from the target are reported. Third-party hosts are listed, not scanned.
- **Certificate Transparency** (`--ct-watch`, opt-in, as it asks SSLMate's Cert Spotter). The host's unexpired certificates by issuer, the subdomain names they cover, and any from a CA the domain's CAA records don't allow.
- **Certificates.** Validation against Mozilla's root store, including its distrust dates (`--trust-store system` uses the system's), and against Apple's, Google Chrome's, Microsoft's, Android's, and Java's too: a chain some of them trust and others don't is reported, since its users on some platforms get an error. Also the chain (incomplete chains are fetched as browsers do), host names, expiry, key and signature strength (ROCA included, and CA keys using P-256, which Chrome distrusts from March 15, 2027), CA/Browser Forum limits, Certificate Transparency, revocation (OCSP and CRL), and DANE.
  - A server with both an RSA and an ECDSA certificate has both checked, and so does each address of a host behind DNS round robin; the protocol and cipher tests run against one address, so their results describe one server.
  - Servers no current TLS library completes a handshake with (SSL 3.0 only, a DSA certificate, DHE or Camellia suites alone), still common on old appliances, have their certificate read from the handshake itself.
  - Certificates under Symantec's old PKI (VeriSign, GeoTrust, thawte, RapidSSL), which browsers stopped trusting in 2018, are named as such, even with `--trust-store system`.
  - Keys from Debian's broken OpenSSL (CVE-2008-0166) are reported when Debian's lists are given: `--debian-weak-keys` takes the `blacklist.RSA-1024` and `blacklist.RSA-2048` files from the `openssl-blacklist` package (files or URLs). yawast doesn't ship them, since they're GPL-licensed.
- **Protocols and cipher suites.** SSL 2.0 through TLS 1.3 are enumerated with hand-built ClientHellos. yawast flags legacy and weak suites, missing forward secrecy, server preference, key exchange groups (including post-quantum), and weak Diffie-Hellman parameters.
- **Features.** Secure renegotiation, compression, session resumption, OCSP stapling, ALPN, version intolerance, and more.
- **Vulnerabilities.** Heartbleed, CCS injection, ROBOT, padding oracles, Ticketbleed, and Opossum, each tested directly.
- **A grade.** The configuration rated by Qualys SSL Labs' [SSL Server Rating Guide](https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide) (2009r): A+ to F, or T (not trusted) and M (name mismatch), with the score and the rules that capped it (the `tls.grade` observation). It's read from what the other checks found, so a check left out (`--checks`) leaves its caps out too; for websites, the HSTS header counts toward A+.
- **Client simulation.** What Chrome, Firefox, Safari, Java (8 to 21), OpenSSL (1.0.1 to 3.0), Python, Node.js, and Go would negotiate with the server, from the enumeration (the `tls.clients` observation), and which current ones can't connect at all (`tls.client.cannot-connect`). The clients' handshakes are captured from the clients themselves each week, on Linux, macOS, and Windows (Edge and SChannel among them); Android isn't included.
- **Encrypted Client Hello.** Where the host's HTTPS record publishes an ECH configuration, a handshake that uses it: a server that rejects it (an out-of-date record, or ECH turned off) is reported.
- **Named attacks.** Findings name the attacks a weakness enables (SWEET32, LUCKY13, BEAST, FREAK, Logjam, Raccoon, and others), so they match what other tools report.

`yawast scan` also reports BREACH (`http.breach`): an HTTPS page compressed with gzip or deflate that holds an anti-forgery token and echoes request input.

Each result is a finding (a problem) or an observation (a fact, such as the protocols and suites in server order, or each certificate in the chain with its key and signature algorithm).

```sh
yawast tls example.com:443 --checks tls.certificate --format json
```

TLS checks always connect directly, never through `--proxy`.
