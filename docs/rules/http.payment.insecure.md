---
layout: doc
title: "Payment Page or Card Form Over HTTP"
permalink: /rules/http.payment.insecure/
section: reference
rule: http.payment.insecure
description: "A payment page is served over plain HTTP, or its card form posts to an http:// address: card numbers and security codes cross the network unencrypted, readable and changeable by anyone on the path."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.payment.insecure</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/319.html">CWE-319</a></p>

## What it means

A payment page is served over plain HTTP, or its card form posts to an http:// address: card numbers and security codes cross the network unencrypted, readable and changeable by anyone on the path. PCI DSS (requirement 4.2.1) requires strong cryptography for card data on public networks.

## How to fix it

Serve payment pages only over HTTPS (with HSTS), and post card forms only to https:// addresses.

## How yawast finds it

The [`http.payment`](/checks/#http.payment) check (Payment pages): Finds pages with card fields or a payment provider's embedded form, lists their scripts, and reports other sites' scripts without integrity checks, no script-restricting Content-Security-Policy, and HTTP. It runs at the passive level.

## References

- [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

## Related findings

- [Payment Page Without a Script-Restricting Content Security Policy](/rules/http.payment.no-csp/) (`http.payment.no-csp`)
- [Payment Page Loads Scripts Without Integrity Checks](/rules/http.payment.script-integrity/) (`http.payment.script-integrity`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
