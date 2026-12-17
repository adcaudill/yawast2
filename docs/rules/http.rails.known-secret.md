---
layout: doc
title: "Rails Session Cookie Made With a Known secret_key_base"
permalink: /rules/http.rails.known-secret/
section: reference
rule: http.rails.known-secret
description: "The site's Rails session cookie is encrypted or signed with a secret_key_base (or, on Rails 3, secret_token) known to be used: one a product ships in its example configuration (the evidence names which)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.rails.known-secret</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/321.html">CWE-321</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/798.html">CWE-798</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/502.html">CWE-502</a></p>

## What it means

The site's Rails session cookie is encrypted or signed with a secret_key_base (or, on Rails 3, secret_token) known to be used: one a product ships in its example configuration (the evidence names which). With it, anyone can read and forge the session, signing in as any user, and where the cookie serializer is Marshal (the default before Rails 4.1, and kept by many upgraded apps), forge Ruby objects that run code when the session is loaded. yawast verified the cookie offline; it sent nothing forged.

## How to fix it

Generate a new secret_key_base (bin/rails secret), set it through credentials or SECRET_KEY_BASE from the environment, and keep it out of source control; rotating it signs out every session. Use the JSON cookie serializer.

## How yawast finds it

The [`http.known-secrets`](/checks/#http.known-secrets) check (Cookies signed with a known framework secret (Express, Laravel, Rails)): Checks the cookies the site sets, offline, for signatures and MACs made with secrets known to be used: Express's signed cookies, Laravel's encrypted cookies (APP_KEY), and Rails's session cookie (secret_key_base). Sends nothing. It runs at the passive level.

## References

- [Rails - Securing Rails Applications, custom credentials](https://guides.rubyonrails.org/security.html#custom-credentials)
- [CWE-321](https://cwe.mitre.org/data/definitions/321.html)
- [CWE-798](https://cwe.mitre.org/data/definitions/798.html)
- [CWE-502](https://cwe.mitre.org/data/definitions/502.html)

## Related findings

- [Express Cookies Signed With a Known Secret](/rules/http.express.known-secret/) (`http.express.known-secret`)
- [Laravel Cookies Encrypted With a Known APP_KEY](/rules/http.laravel.known-key/) (`http.laravel.known-key`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
