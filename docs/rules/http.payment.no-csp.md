---
layout: doc
title: "Payment Page Without a Script-Restricting Content Security Policy"
permalink: /rules/http.payment.no-csp/
section: reference
rule: http.payment.no-csp
description: "A payment page has no Content-Security-Policy that restricts where scripts come from (none, report-only, or one that allows any source), so an injected or changed script runs, and sends what's typed into the card form wherever it likes, without the browser blocking or reporting it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.payment.no-csp</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1021.html">CWE-1021</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/829.html">CWE-829</a></p>

## What it means

A payment page has no Content-Security-Policy that restricts where scripts come from (none, report-only, or one that allows any source), so an injected or changed script runs, and sends what's typed into the card form wherever it likes, without the browser blocking or reporting it. PCI DSS (requirement 11.6.1) requires detecting unauthorized changes to payment pages' headers and contents; a restrictive policy with reporting is the usual way.

## How to fix it

Send a Content-Security-Policy on payment pages that lists the script sources allowed (with nonces or hashes for inline scripts) and where to report violations, and watch the reports.

## How yawast finds it

The [`http.payment`](/checks/#http.payment) check (Payment pages): Finds pages with card fields or a payment provider's embedded form, lists their scripts, and reports other sites' scripts without integrity checks, no script-restricting Content-Security-Policy, and HTTP. It runs at the passive level.

## References

- [CWE-1021](https://cwe.mitre.org/data/definitions/1021.html)
- [CWE-829](https://cwe.mitre.org/data/definitions/829.html)

## Related findings

- [Payment Page or Card Form Over HTTP](/rules/http.payment.insecure/) (`http.payment.insecure`)
- [Payment Page Loads Scripts Without Integrity Checks](/rules/http.payment.script-integrity/) (`http.payment.script-integrity`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
