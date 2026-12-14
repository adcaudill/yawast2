---
layout: doc
title: "Sensitive Data in a URL"
permalink: /rules/http.content.sensitive-url/
section: reference
rule: http.content.sensitive-url
description: "The site puts sensitive data in URLs: a token or API key, a JSON Web Token, a CSRF token, an email address, or a card number, in its links, redirects, or the requests its scripts make."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.content.sensitive-url</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/598.html">CWE-598</a></p>

## What it means

The site puts sensitive data in URLs: a token or API key, a JSON Web Token, a CSRF token, an email address, or a card number, in its links, redirects, or the requests its scripts make. URLs are kept in browser history, written to server, proxy, and analytics logs, and, where the page's referrer policy allows (see referer_sent_to), sent to other sites in the Referer header, so the data is exposed far beyond the request that needed it.

## How to fix it

Send credentials and personal data in request bodies or headers, not URLs. Where a link must carry a token (a password reset, an email confirmation), make it single-use and short-lived, exchange it for a session at once, and redirect to a URL without it; send Referrer-Policy: no-referrer on such pages.

## How yawast finds it

The [`http.urls`](/checks/#http.urls) check (Sensitive data in URLs): Finds passwords (sign-in forms submitted with GET, and passwords in URLs), session IDs, and tokens, keys, email addresses, and card numbers in the URLs the site links to, redirects to, and requests. It runs at the passive level.

## References

- [OWASP - Information exposure through query strings in URL](https://owasp.org/www-community/vulnerabilities/Information_exposure_through_query_strings_in_url)
- [CWE-598](https://cwe.mitre.org/data/definitions/598.html)

## Related findings

- [Password in a URL](/rules/auth.password.in-url/) (`auth.password.in-url`)
- [Session ID in the URL](/rules/auth.session.in-url/) (`auth.session.in-url`)
- [Card Security Code in a URL](/rules/http.content.card-security-code/) (`http.content.card-security-code`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
