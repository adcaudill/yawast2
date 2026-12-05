---
layout: doc
title: "Certificate Revoked"
permalink: /rules/tls.cert.revoked/
section: reference
rule: tls.cert.revoked
description: "The CA has revoked the server's certificate (according to a stapled OCSP response, its CRL, or its OCSP responder), often because its key was compromised."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.cert.revoked</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/299.html">CWE-299</a></p>

## What it means

The CA has revoked the server's certificate (according to a stapled OCSP response, its CRL, or its OCSP responder), often because its key was compromised.

## How to fix it

Replace the certificate with a new key, and find out why it was revoked.

## How yawast finds it

The [`tls.revocation`](/checks/#tls.revocation) check (TLS certificate revocation): Checks whether the certificate is revoked: stapled OCSP, then the CA's CRL, then its OCSP responder. Contacts the CA (exclude it to avoid that). It runs at the passive level.

## References

- [CWE-299](https://cwe.mitre.org/data/definitions/299.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
