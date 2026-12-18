---
layout: doc
title: "PHP 8.1.0-dev Backdoor (zerodium)"
permalink: /rules/app.php.zerodium-backdoor/
section: reference
rule: app.php.zerodium-backdoor
description: "The server runs a build of PHP 8.1.0-dev from the php-src commits backdoored in March 2021: a User-Agentt header starting \"zerodium\" has the rest run as PHP."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>app.php.zerodium-backdoor</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/506.html">CWE-506</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/94.html">CWE-94</a></p>

## What it means

The server runs a build of PHP 8.1.0-dev from the php-src commits backdoored in March 2021: a User-Agentt header starting "zerodium" has the rest run as PHP. yawast's header echoed a marker and a product into the page. Anyone runs code on the server without credentials.

## How to fix it

Replace this PHP build with a release from php.net or your distribution (8.1.0-dev was never a release), and treat the server as compromised: anyone who knew of the backdoor could use it.

## How yawast finds it

The [`apps.php-backdoor`](/checks/#apps.php-backdoor) check (PHP 8.1.0-dev backdoor (zerodium)): On a page served by PHP 8.1.0-dev, sends the backdoor's User-Agentt header with code echoing a marker and a product: both in the page mean the backdoor ran it. It runs at the safe level.

## References

- [php-src - Changes to Git commit workflow (the backdoor)](https://news-web.php.net/php.internals/113838)
- [CWE-506](https://cwe.mitre.org/data/definitions/506.html)
- [CWE-94](https://cwe.mitre.org/data/definitions/94.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
