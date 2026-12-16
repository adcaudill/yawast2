---
layout: doc
title: "TLS 1.0 or 1.1 Enabled"
permalink: /rules/tls.protocol.deprecated/
section: reference
rule: tls.protocol.deprecated
description: "The server accepts TLS 1.0 or TLS 1.1, which RFC 8996 deprecated in 2021: they rely on SHA-1 and MD5 in the handshake and lack AEAD ciphers."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.protocol.deprecated</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/327.html">CWE-327</a></p>

## What it means

The server accepts TLS 1.0 or TLS 1.1, which RFC 8996 deprecated in 2021: they rely on SHA-1 and MD5 in the handshake and lack AEAD ciphers. Browsers no longer use them; other clients still might.

## Impact

Clients that negotiate TLS 1.0 or 1.1 use protocol versions with known weaknesses and without modern cipher suites, and the server's support for them may fail compliance requirements (PCI DSS requires their removal).

## How it works

TLS 1.0 and 1.1 were deprecated by RFC 8996 in 2021, and current browsers no
longer support them. Every supported client speaks TLS 1.2 or 1.3.

## How to fix it

Allow only TLS 1.2 and 1.3:

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
```

```apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
```

On load balancers and CDNs, choose a security policy with a TLS 1.2 minimum.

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
- [Cipher Suites Not Approved for Federal Systems](/rules/tls.cipher.non-fips/) (`tls.cipher.non-fips`)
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
