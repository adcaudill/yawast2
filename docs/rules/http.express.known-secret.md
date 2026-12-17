---
layout: doc
title: "Express Cookies Signed With a Known Secret"
permalink: /rules/http.express.known-secret/
section: reference
rule: http.express.known-secret
description: "The site signs its cookies (express-session's session ID, cookie-parser's signed cookies, or cookie-session's session) with a secret known to be used: one from Express's documentation or examples (\"keyboard cat\", from express-session's README, is the best known), or a placeholder."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.express.known-secret</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/321.html">CWE-321</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/798.html">CWE-798</a></p>

## What it means

The site signs its cookies (express-session's session ID, cookie-parser's signed cookies, or cookie-session's session) with a secret known to be used: one from Express's documentation or examples ("keyboard cat", from express-session's README, is the best known), or a placeholder. Whoever knows it can sign cookies of their own: a session ID of their choosing (session fixation, or guessing another user's), or, with cookie-session, the whole session, with whatever user and roles it holds. yawast verified the signature offline; it sent no forged cookie.

## How to fix it

Set the secret to a long random value kept out of source control (express-session's secret, cookieParser(secret), cookie-session's keys), from the environment or a secrets store; rotating it signs out every session.

## How yawast finds it

The [`http.known-secrets`](/checks/#http.known-secrets) check (Cookies signed with a known framework secret (Express, Laravel, Rails)): Checks the cookies the site sets, offline, for signatures and MACs made with secrets known to be used: Express's signed cookies, Laravel's encrypted cookies (APP_KEY), and Rails's session cookie (secret_key_base). Sends nothing. It runs at the passive level.

## References

- [express-session - secret](https://github.com/expressjs/session#secret)
- [CWE-321](https://cwe.mitre.org/data/definitions/321.html)
- [CWE-798](https://cwe.mitre.org/data/definitions/798.html)

## Related findings

- [Laravel Cookies Encrypted With a Known APP_KEY](/rules/http.laravel.known-key/) (`http.laravel.known-key`)
- [Rails Session Cookie Made With a Known secret_key_base](/rules/http.rails.known-secret/) (`http.rails.known-secret`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
