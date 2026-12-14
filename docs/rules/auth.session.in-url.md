---
layout: doc
title: "Session ID in the URL"
permalink: /rules/auth.session.in-url/
section: reference
rule: auth.session.in-url
description: "The site puts a session ID in URLs: the value of one of its session cookies, a session parameter such as ;jsessionid= or PHPSESSID=, or ASP.NET's cookieless /(S(...))/ path."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.session.in-url</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/598.html">CWE-598</a></p>

## What it means

The site puts a session ID in URLs: the value of one of its session cookies, a session parameter such as ;jsessionid= or PHPSESSID=, or ASP.NET's cookieless /(S(...))/ path. URLs are kept in browser history and bookmarks, written to server, proxy, and analytics logs, copied when users share links, and sent to other sites in the Referer header, so the session goes with them; a link with a session ID chosen by an attacker also makes session fixation easy.

## How to fix it

Keep sessions in cookies only (HttpOnly, Secure): turn off URL rewriting (Java's tracking-mode COOKIE, PHP's session.use_only_cookies = 1 and session.use_trans_sid = 0, ASP.NET's cookieless="UseCookies"), and don't build links with the session in them.

## How yawast finds it

The [`http.urls`](/checks/#http.urls) check (Sensitive data in URLs): Finds passwords (sign-in forms submitted with GET, and passwords in URLs), session IDs, and tokens, keys, email addresses, and card numbers in the URLs the site links to, redirects to, and requests. It runs at the passive level.

## References

- [OWASP Session Management Cheat Sheet - Session ID Exchange Mechanism](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#session-id-exchange-mechanism)
- [CWE-598](https://cwe.mitre.org/data/definitions/598.html)

## Related findings

- [Password in a URL](/rules/auth.password.in-url/) (`auth.password.in-url`)
- [Card Security Code in a URL](/rules/http.content.card-security-code/) (`http.content.card-security-code`)
- [Sensitive Data in a URL](/rules/http.content.sensitive-url/) (`http.content.sensitive-url`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
