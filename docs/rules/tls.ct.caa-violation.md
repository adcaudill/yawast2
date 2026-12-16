---
layout: doc
title: "Certificate From a CA the Domain's CAA Records Don't Allow"
permalink: /rules/tls.ct.caa-violation/
section: reference
rule: tls.ct.caa-violation
description: "Certificate Transparency logs show an unexpired, unrevoked certificate for the host (or a subdomain) from a certificate authority that the CAA records governing its names don't allow today."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.ct.caa-violation</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/295.html">CWE-295</a></p>

## What it means

Certificate Transparency logs show an unexpired, unrevoked certificate for the host (or a subdomain) from a certificate authority that the CAA records governing its names don't allow today. CAs must check CAA before issuing, so either the certificate was mis-issued (by mistake, or for an attacker who could pass the CA's validation), or the records changed after it was issued; recent certificates are reported as firm, older ones as tentative. Found with --ct-watch.

## How to fix it

Check whether the certificate was requested by your organization. If not, report it to the issuing CA for revocation and investigate how validation was passed; if it was, update the CAA records to allow the CA, or replace the certificate.

## How yawast finds it

The [`tls.ct-watch`](/checks/#tls.ct-watch) check (Certificate Transparency watch): With --ct-watch, lists the host's unexpired certificates in CT logs (via Cert Spotter) by issuer, and reports those whose issuer the domain's CAA records don't allow. It runs at the passive level.

## References

- [CWE-295](https://cwe.mitre.org/data/definitions/295.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
