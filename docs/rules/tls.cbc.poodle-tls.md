---
layout: doc
title: "POODLE-TLS (CBC Padding Not Checked)"
permalink: /rules/tls.cbc.poodle-tls/
section: reference
rule: tls.cbc.poodle-tls
description: "The server accepted a TLS record whose CBC padding bytes were wrong (with a valid MAC): it checks only the padding length, as SSL 3.0 did, so the POODLE attack works over TLS (CVE-2014-8730 and similar, mostly in load balancers and TLS offload devices)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.cbc.poodle-tls</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/354.html">CWE-354</a></p>

## What it means

The server accepted a TLS record whose CBC padding bytes were wrong (with a valid MAC): it checks only the padding length, as SSL 3.0 did, so the POODLE attack works over TLS (CVE-2014-8730 and similar, mostly in load balancers and TLS offload devices).

## How to fix it

Update the device or TLS stack; disabling CBC suites also removes the exposure.

## How yawast finds it

The [`tls.padding-oracle`](/checks/#tls.padding-oracle) check (CBC padding oracles): Sends malformed CBC records (bad MAC, bad padding, padding without room for a MAC) and compares the server's reactions. It runs at the safe level.

## References

- [CVE-2014-8730](https://nvd.nist.gov/vuln/detail/CVE-2014-8730)
- [CWE-354](https://cwe.mitre.org/data/definitions/354.html)

## Related findings

- [CBC Padding Oracle](/rules/tls.cbc.padding-oracle/) (`tls.cbc.padding-oracle`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
