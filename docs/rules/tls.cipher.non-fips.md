---
layout: doc
title: "Cipher Suites Not Approved for Federal Systems"
permalink: /rules/tls.cipher.non-fips/
section: reference
rule: tls.cipher.non-fips
description: "The server offers cipher suites outside what NIST approves for systems that must use FIPS-approved cryptography (SP 800-52 Rev."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.cipher.non-fips</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/327.html">CWE-327</a></p>

## What it means

The server offers cipher suites outside what NIST approves for systems that must use FIPS-approved cryptography (SP 800-52 Rev. 2, SP 800-131A Rev. 2): ciphers other than AES (ChaCha20-Poly1305, Camellia, ARIA, SEED, 3DES, and weaker), MD5 MACs, or RSA key transport, which is disallowed after 2023. Some of these are strong (ChaCha20-Poly1305), just not approved. Reported only with --compliance nist-800-53; whether the server's cryptographic module is FIPS 140 validated isn't observable.

## How to fix it

Offer only TLS 1.2 and 1.3 suites with ECDHE or DHE key exchange and AES-GCM (or AES-CCM), and TLS 1.3's TLS_AES_128_GCM_SHA256 and TLS_AES_256_GCM_SHA384, from a FIPS 140 validated module.

## How yawast finds it

The [`tls.config`](/checks/#tls.config) check (TLS protocols, cipher suites, and key exchange): Enumerates protocol versions, cipher suites, groups, and key exchange parameters with raw ClientHellos, and compares the configuration with Mozilla's profiles. It runs at the safe level.

## References

- [CWE-327](https://cwe.mitre.org/data/definitions/327.html)

## Related findings

- [3DES Cipher Suites (64-bit Block)](/rules/tls.cipher.3des/) (`tls.cipher.3des`)
- [3DES Cipher Suites Accepted as a Fallback](/rules/tls.cipher.3des.fallback/) (`tls.cipher.3des.fallback`)
- [CBC Cipher Suites in TLS 1.2](/rules/tls.cipher.cbc/) (`tls.cipher.cbc`)
- [Cipher Suites With Truncated Authentication Tags](/rules/tls.cipher.ccm8/) (`tls.cipher.ccm8`)
- [Server Does Not Enforce Its Cipher Suite Order](/rules/tls.cipher.client-order/) (`tls.cipher.client-order`)
- [DES, RC2, or IDEA Cipher Suites](/rules/tls.cipher.des-rc2-idea/) (`tls.cipher.des-rc2-idea`)
- [Export Cipher Suites](/rules/tls.cipher.export/) (`tls.cipher.export`)
- [Integrity-Only TLS 1.3 Cipher Suites](/rules/tls.cipher.integrity-only/) (`tls.cipher.integrity-only`)
- [No AEAD Cipher Suite in TLS 1.2](/rules/tls.cipher.no-aead/) (`tls.cipher.no-aead`)
- [Cipher Suites Without Forward Secrecy](/rules/tls.cipher.no-forward-secrecy/) (`tls.cipher.no-forward-secrecy`)
- [Cipher Suites Without Forward Secrecy Accepted as a Fallback](/rules/tls.cipher.no-forward-secrecy.fallback/) (`tls.cipher.no-forward-secrecy.fallback`)
- [NULL or Anonymous Cipher Suites](/rules/tls.cipher.null-anon/) (`tls.cipher.null-anon`)
- [RC4 Cipher Suites](/rules/tls.cipher.rc4/) (`tls.cipher.rc4`)
- [RC4 Cipher Suites Accepted as a Fallback](/rules/tls.cipher.rc4.fallback/) (`tls.cipher.rc4.fallback`)
- [Diffie-Hellman Group Below 1024 Bits](/rules/tls.dh.broken/) (`tls.dh.broken`)
- [Diffie-Hellman Key Reuse](/rules/tls.dh.key-reuse/) (`tls.dh.key-reuse`)
- [Well-Known Diffie-Hellman Prime Below 2048 Bits](/rules/tls.dh.known-prime/) (`tls.dh.known-prime`)
- [Diffie-Hellman Group Below 2048 Bits](/rules/tls.dh.weak/) (`tls.dh.weak`)
- [DROWN (SSL 2.0 Enabled)](/rules/tls.drown/) (`tls.drown`)
- [ECDHE Key Reuse](/rules/tls.ecdh.key-reuse/) (`tls.ecdh.key-reuse`)
- [Weak or Deprecated Elliptic Curves](/rules/tls.ecdh.weak-group/) (`tls.ecdh.weak-group`)
- [No Post-Quantum Key Exchange](/rules/tls.kx.no-post-quantum/) (`tls.kx.no-post-quantum`)
- [POODLE (SSL 3.0 with CBC Suites)](/rules/tls.poodle/) (`tls.poodle`)
- [TLS 1.0 or 1.1 Enabled](/rules/tls.protocol.deprecated/) (`tls.protocol.deprecated`)
- [TLS ClientHello Intolerance](/rules/tls.protocol.intolerance/) (`tls.protocol.intolerance`)
- [TLS 1.3 Downgrade Protection Missing](/rules/tls.protocol.no-downgrade-sentinel/) (`tls.protocol.no-downgrade-sentinel`)
- [Neither TLS 1.2 nor TLS 1.3 Supported](/rules/tls.protocol.no-modern/) (`tls.protocol.no-modern`)
- [TLS 1.3 Not Supported](/rules/tls.protocol.no-tls13/) (`tls.protocol.no-tls13`)
- [SSL 2.0 Enabled](/rules/tls.protocol.sslv2/) (`tls.protocol.sslv2`)
- [SSL 3.0 Enabled](/rules/tls.protocol.sslv3/) (`tls.protocol.sslv3`)
- [MD5 Handshake Signature Accepted](/rules/tls.sigalg.md5/) (`tls.sigalg.md5`)
- [SHA-1 Handshake Signature Accepted](/rules/tls.sigalg.sha1/) (`tls.sigalg.sha1`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
