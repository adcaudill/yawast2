---
layout: doc
title: "Heartbleed"
permalink: /rules/tls.heartbleed/
section: reference
rule: tls.heartbleed
description: "The server answers heartbeat requests without checking the claimed payload length (CVE-2014-0160, OpenSSL 1.0.1 to 1.0.1f), so a request can make it return up to 64 KB of its memory at a time: private keys, session keys, and other users' data."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.heartbleed</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/125.html">CWE-125</a></p>

## What it means

The server answers heartbeat requests without checking the claimed payload length (CVE-2014-0160, OpenSSL 1.0.1 to 1.0.1f), so a request can make it return up to 64 KB of its memory at a time: private keys, session keys, and other users' data. The probe claimed only its own bytes, so no server memory was read.

## How to fix it

Update OpenSSL, then treat the private key and any credentials or sessions as exposed: replace the key and certificate, and reset secrets.

## How yawast finds it

The [`tls.heartbleed`](/checks/#tls.heartbleed) check (Heartbleed): Sends a heartbeat request whose claimed length covers only the probe's own bytes: a vulnerable server echoes them, a patched one discards the request. It runs at the safe level.

## References

- [CVE-2014-0160](https://nvd.nist.gov/vuln/detail/CVE-2014-0160)
- [Heartbleed](https://heartbleed.com/)
- [CWE-125](https://cwe.mitre.org/data/definitions/125.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
