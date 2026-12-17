---
layout: doc
title: "Symfony Fragments Signed With a Known APP_SECRET"
permalink: /rules/http.symfony.known-secret/
section: reference
rule: http.symfony.known-secret
description: "Symfony's fragment handler (/_fragment) is on, and accepts URLs signed with an APP_SECRET known to be used: one Symfony or a project ships in its example configuration (the evidence names which)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.symfony.known-secret</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/321.html">CWE-321</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/798.html">CWE-798</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/94.html">CWE-94</a></p>

## What it means

Symfony's fragment handler (/_fragment) is on, and accepts URLs signed with an APP_SECRET known to be used: one Symfony or a project ships in its example configuration (the evidence names which). The handler renders whatever controller a signed URL names, with the arguments it gives, so whoever knows the secret runs code on the server (through Symfony's own controllers, or PHP functions they call). The secret also signs Symfony's remember-me cookies, login links, and CSRF tokens. yawast signed URLs naming a controller that doesn't exist: they got past the signature check, and a wrong signature didn't; no controller ran.

## How to fix it

Set APP_SECRET to a long random value (php -r "echo bin2hex(random_bytes(32));"), from the environment or Symfony's secrets vault, out of committed .env files; rotate it (sessions and remember-me cookies end). Turn fragments off unless ESI, SSI, or hinclude need them (framework.fragments), and keep Symfony updated.

## How yawast finds it

The [`http.symfony-fragment`](/checks/#http.symfony-fragment) check (Symfony fragments signed with a known APP_SECRET): On PHP sites, asks for Symfony's /_fragment: when it's refused (fragments are on), signs fragment URLs naming a controller that doesn't exist with APP_SECRETs known to be used; one that gets past the signature check (to a missing controller, not a refusal) is the site's. No controller runs. It runs at the safe level.

## References

- [Symfony - APP_SECRET (framework.secret)](https://symfony.com/doc/current/reference/configuration/framework.html#secret)
- [Ambionics - Symfony secret fragment](https://www.ambionics.io/blog/symfony-secret-fragment)
- [CWE-321](https://cwe.mitre.org/data/definitions/321.html)
- [CWE-798](https://cwe.mitre.org/data/definitions/798.html)
- [CWE-94](https://cwe.mitre.org/data/definitions/94.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
