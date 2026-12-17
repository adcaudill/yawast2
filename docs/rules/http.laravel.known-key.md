---
layout: doc
title: "Laravel Cookies Encrypted With a Known APP_KEY"
permalink: /rules/http.laravel.known-key/
section: reference
rule: http.laravel.known-key
description: "The site's Laravel cookies (the session, XSRF-TOKEN) carry a MAC made with an APP_KEY known to be used: Laravel's own example value before 5.3, or one a product ships in its example configuration (the evidence names which)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.laravel.known-key</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/321.html">CWE-321</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/798.html">CWE-798</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/502.html">CWE-502</a></p>

## What it means

The site's Laravel cookies (the session, XSRF-TOKEN) carry a MAC made with an APP_KEY known to be used: Laravel's own example value before 5.3, or one a product ships in its example configuration (the evidence names which). With the key, anyone can decrypt the site's cookies and encrypt values it trusts: forged sessions and CSRF tokens, and, where Laravel unserializes what it decrypts (cookies before 5.6.30, CVE-2018-15133, and an application's own decrypt() calls), PHP objects whose gadget chains run code. Hundreds of leaked APP_KEYs have been used this way. yawast verified the MAC offline; it sent nothing forged.

## How to fix it

Generate a new key (php artisan key:generate), set it in APP_KEY from the environment rather than a committed .env, and keep it out of source control; rotating it invalidates sessions and anything the application encrypted with the old key (re-encrypt stored data, or use APP_PREVIOUS_KEYS). Update Laravel.

## How yawast finds it

The [`http.known-secrets`](/checks/#http.known-secrets) check (Cookies signed with a known framework secret (Express, Laravel, Rails)): Checks the cookies the site sets, offline, for signatures and MACs made with secrets known to be used: Express's signed cookies, Laravel's encrypted cookies (APP_KEY), and Rails's session cookie (secret_key_base). Sends nothing. It runs at the passive level.

## References

- [Laravel - Encryption](https://laravel.com/docs/encryption)
- [CVE-2018-15133](https://nvd.nist.gov/vuln/detail/CVE-2018-15133)
- [CWE-321](https://cwe.mitre.org/data/definitions/321.html)
- [CWE-798](https://cwe.mitre.org/data/definitions/798.html)
- [CWE-502](https://cwe.mitre.org/data/definitions/502.html)

## Related findings

- [Express Cookies Signed With a Known Secret](/rules/http.express.known-secret/) (`http.express.known-secret`)
- [Rails Session Cookie Made With a Known secret_key_base](/rules/http.rails.known-secret/) (`http.rails.known-secret`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
