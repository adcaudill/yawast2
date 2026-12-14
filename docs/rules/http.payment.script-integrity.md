---
layout: doc
title: "Payment Page Loads Scripts Without Integrity Checks"
permalink: /rules/http.payment.script-integrity/
section: reference
rule: http.payment.script-integrity
description: "A payment page (one with card fields, or one that embeds a payment provider's form) loads scripts from other sites without Subresource Integrity."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.payment.script-integrity</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/829.html">CWE-829</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/353.html">CWE-353</a></p>

## What it means

A payment page (one with card fields, or one that embeds a payment provider's form) loads scripts from other sites without Subresource Integrity. Whoever controls those sites, or compromises them, changes the scripts that run beside the card form: the way card skimmers (Magecart) are planted. PCI DSS (requirement 6.4.3) requires every script on a payment page to be authorized, its integrity assured, and inventoried. The evidence lists the scripts.

## How to fix it

Load third-party scripts on payment pages only where they're needed, with integrity attributes (or served from the site after review), and keep an inventory of each with the reason it's there.

## How yawast finds it

The [`http.payment`](/checks/#http.payment) check (Payment pages): Finds pages with card fields or a payment provider's embedded form, lists their scripts, and reports other sites' scripts without integrity checks, no script-restricting Content-Security-Policy, and HTTP. It runs at the passive level.

## References

- [PCI SSC - Guidance for PCI DSS Requirements 6.4.3 and 11.6.1](https://www.pcisecuritystandards.org/document_library/)
- [CWE-829](https://cwe.mitre.org/data/definitions/829.html)
- [CWE-353](https://cwe.mitre.org/data/definitions/353.html)

## Related findings

- [Payment Page or Card Form Over HTTP](/rules/http.payment.insecure/) (`http.payment.insecure`)
- [Payment Page Without a Script-Restricting Content Security Policy](/rules/http.payment.no-csp/) (`http.payment.no-csp`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
