---
layout: doc
title: "No CAA Records"
permalink: /rules/dns.caa.missing/
section: reference
rule: dns.caa.missing
description: "Neither the host name nor any parent domain publishes a CAA record, so every certificate authority may issue certificates for it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>dns.caa.missing</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/295.html">CWE-295</a></p>

## What it means

Neither the host name nor any parent domain publishes a CAA record, so every certificate authority may issue certificates for it. CAA limits issuance to the authorities the owner uses, which reduces the damage of a mis-issuance or a compromised validation at another CA.

## How to fix it

Publish CAA records naming the certificate authorities you use (for example: example.com. CAA 0 issue "letsencrypt.org").

## How yawast finds it

The [`dns.caa`](/checks/#dns.caa) check (CAA records): Finds the CAA records that apply to the host name (RFC 8659) and reports when there are none. It runs at the passive level.

## References

- [RFC 8659 - DNS Certification Authority Authorization](https://www.rfc-editor.org/rfc/rfc8659)
- [CWE-295](https://cwe.mitre.org/data/definitions/295.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
