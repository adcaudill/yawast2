---
layout: doc
title: "Card Security Code in a URL"
permalink: /rules/http.content.card-security-code/
section: reference
rule: http.content.card-security-code
description: "A URL the site links to, redirects to, or requests carries a card security code (a parameter named cvv, cvc, cvv2, csc, security_code, or the like, holding three or four digits)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.content.card-security-code</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/598.html">CWE-598</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/359.html">CWE-359</a></p>

## What it means

A URL the site links to, redirects to, or requests carries a card security code (a parameter named cvv, cvc, cvv2, csc, security_code, or the like, holding three or four digits). URLs are kept in server and proxy logs, browser history, and Referer headers sent to other sites; PCI DSS forbids keeping the code after authorization at all.

## How to fix it

Send card data only in the body of a POST over HTTPS, ideally straight to the payment provider (its hosted fields), never in a URL.

## How yawast finds it

The [`http.urls`](/checks/#http.urls) check (Sensitive data in URLs): Finds passwords (sign-in forms submitted with GET, and passwords in URLs), session IDs, and tokens, keys, email addresses, and card numbers in the URLs the site links to, redirects to, and requests. It runs at the passive level.

## References

- [CWE-598](https://cwe.mitre.org/data/definitions/598.html)
- [CWE-359](https://cwe.mitre.org/data/definitions/359.html)

## Related findings

- [Password in a URL](/rules/auth.password.in-url/) (`auth.password.in-url`)
- [Session ID in the URL](/rules/auth.session.in-url/) (`auth.session.in-url`)
- [Sensitive Data in a URL](/rules/http.content.sensitive-url/) (`http.content.sensitive-url`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
