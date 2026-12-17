---
layout: doc
title: "ThinkPHP _method Override Remote Code Execution"
permalink: /rules/app.thinkphp.method-override-rce/
section: reference
rule: app.thinkphp.method-override-rce
description: "ThinkPHP 5.0 (5.0.23 and earlier) let a POST request's _method value call the request's constructor, rebuilding it from the body, filters included: yawast had its filters run md5() on a marker through the captcha route, and the hash came back."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>app.thinkphp.method-override-rce</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/94.html">CWE-94</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/915.html">CWE-915</a></p>

## What it means

ThinkPHP 5.0 (5.0.23 and earlier) let a POST request's _method value call the request's constructor, rebuilding it from the body, filters included: yawast had its filters run md5() on a marker through the captcha route, and the hash came back. Anyone can run any PHP function, and commands, without credentials.

## How to fix it

Update ThinkPHP to 5.0.24 or later (5.x is long unsupported: move to a maintained release). Until then, refuse _method=__construct at a proxy.

## How yawast finds it

The [`apps.thinkphp`](/checks/#apps.thinkphp) check (ThinkPHP 5 remote code execution (invokefunction, CVE-2018-20062; _method override)): On PHP sites, asks ThinkPHP's router to call md5() on a random marker, through the invokefunction route and through the _method override: the hash in the page means any PHP function runs. md5 and printf change nothing. It runs at the safe level.

## References

- [ThinkPHP 5.0.24 release (the fix)](https://github.com/top-think/framework/releases/tag/v5.0.24)
- [CWE-94](https://cwe.mitre.org/data/definitions/94.html)
- [CWE-915](https://cwe.mitre.org/data/definitions/915.html)

## Related findings

- [ThinkPHP invokefunction Remote Code Execution (CVE-2018-20062)](/rules/app.thinkphp.cve-2018-20062/) (`app.thinkphp.cve-2018-20062`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
