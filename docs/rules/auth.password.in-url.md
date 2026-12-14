---
layout: doc
title: "Password in a URL"
permalink: /rules/auth.password.in-url/
section: reference
rule: auth.password.in-url
description: "Passwords go in URLs: a sign-in or account form with a password input is submitted with GET, so its password ends up in the query string; signing in sent the password in a URL, or led to a page whose URL holds it; or a link carries a password parameter."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.password.in-url</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/598.html">CWE-598</a></p>

## What it means

Passwords go in URLs: a sign-in or account form with a password input is submitted with GET, so its password ends up in the query string; signing in sent the password in a URL, or led to a page whose URL holds it; or a link carries a password parameter. URLs are kept in browser history, written to server, proxy, and analytics logs, and sent to other sites in the Referer header, so the password is exposed long after it was typed.

## How to fix it

Submit forms with a password input with POST (method="post"), over HTTPS, and send passwords from scripts in the request body; never redirect to, or link to, a URL with a password in it.

## How yawast finds it

The [`http.urls`](/checks/#http.urls) check (Sensitive data in URLs): Finds passwords (sign-in forms submitted with GET, and passwords in URLs), session IDs, and tokens, keys, email addresses, and card numbers in the URLs the site links to, redirects to, and requests. It runs at the passive level.

## References

- [OWASP - Information exposure through query strings in URL](https://owasp.org/www-community/vulnerabilities/Information_exposure_through_query_strings_in_url)
- [CWE-598](https://cwe.mitre.org/data/definitions/598.html)

## Related findings

- [Session ID in the URL](/rules/auth.session.in-url/) (`auth.session.in-url`)
- [Card Security Code in a URL](/rules/http.content.card-security-code/) (`http.content.card-security-code`)
- [Sensitive Data in a URL](/rules/http.content.sensitive-url/) (`http.content.sensitive-url`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
