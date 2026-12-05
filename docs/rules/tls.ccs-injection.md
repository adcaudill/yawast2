---
layout: doc
title: "OpenSSL CCS Injection"
permalink: /rules/tls.ccs-injection/
section: reference
rule: tls.ccs-injection
description: "The server accepts a ChangeCipherSpec message before the key exchange (CVE-2014-0224, OpenSSL before 1.0.1h), after which a man-in-the-middle can force keys derived from an empty secret, then read and modify the connection (when the client is vulnerable too)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.ccs-injection</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/295.html">CWE-295</a></p>

## What it means

The server accepts a ChangeCipherSpec message before the key exchange (CVE-2014-0224, OpenSSL before 1.0.1h), after which a man-in-the-middle can force keys derived from an empty secret, then read and modify the connection (when the client is vulnerable too).

## How to fix it

Update OpenSSL.

## How yawast finds it

The [`tls.ccs-injection`](/checks/#tls.ccs-injection) check (OpenSSL CCS injection): Sends ChangeCipherSpec before the key exchange and checks whether the server accepts it. It runs at the safe level.

## References

- [CVE-2014-0224](https://nvd.nist.gov/vuln/detail/CVE-2014-0224)
- [CWE-295](https://cwe.mitre.org/data/definitions/295.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
