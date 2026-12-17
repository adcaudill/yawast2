---
layout: doc
title: "Any TLS Client Certificate Accepted"
permalink: /rules/tls.client-cert.untrusted-accepted/
section: reference
rule: tls.client-cert.untrusted-accepted
description: "The server asks for a TLS client certificate (mutual TLS) and took a self-signed one yawast made up, which no certificate authority it should trust signed: without a certificate it refused, or the made-up one unlocked what the scan's real certificate does."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.client-cert.untrusted-accepted</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/295.html">CWE-295</a></p>

## What it means

The server asks for a TLS client certificate (mutual TLS) and took a self-signed one yawast made up, which no certificate authority it should trust signed: without a certificate it refused, or the made-up one unlocked what the scan's real certificate does. The server (or the application behind it) checks that a certificate was sent, not who issued it: nginx's ssl_verify_client optional_no_ca with the application trusting any certificate header, or a TLS stack set to request but not verify. Anyone can make a certificate and pass.

## How to fix it

Verify client certificates against your own certificate authority (nginx: ssl_verify_client on with ssl_client_certificate; Envoy: require_client_certificate with a trusted_ca), and have the application check the proxy's verification result ($ssl_client_verify = SUCCESS), not only that a certificate is there.

## How yawast finds it

The [`tls.client-cert`](/checks/#tls.client-cert) check (TLS client certificates): Finds whether an HTTPS target asks for a TLS client certificate (mutual TLS), which certificate authorities it names, and whether it requires one, and reports a target that takes a self-signed client certificate yawast makes up, as if any certificate were proof of identity. It runs at the safe level.

## References

- [nginx - ssl_verify_client](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_verify_client)
- [OWASP - Transport Layer Security Cheat Sheet (Client Certificates)](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)
- [CWE-295](https://cwe.mitre.org/data/definitions/295.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
