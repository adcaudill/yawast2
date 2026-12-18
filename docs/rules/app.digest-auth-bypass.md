---
layout: doc
title: "Digest Authentication Bypassed by a Bare User Name (CVE-2018-8715)"
permalink: /rules/app.digest-auth-bypass/
section: reference
rule: app.digest-auth-bypass
description: "The server's HTTP Digest authentication lets a request through on an Authorization header naming a user and nothing else (no nonce, response, or realm): a page that asked for Digest credentials was served that way."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>app.digest-auth-bypass</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/287.html">CWE-287</a></p>

## What it means

The server's HTTP Digest authentication lets a request through on an Authorization header naming a user and nothing else (no nonce, response, or realm): a page that asked for Digest credentials was served that way. Embedthis Appweb before 7.0.3 does this for digest and form authentication (CVE-2018-8715), common in embedded devices' web interfaces. Anyone signs in as that user.

## How to fix it

Update Appweb to 7.0.3 or later (or the device's firmware), and keep management interfaces off networks that don't need them.

## How yawast finds it

The [`apps.digest-bypass`](/checks/#apps.digest-bypass) check (Digest authentication bypassed by a bare user name (CVE-2018-8715)): Asks pages that answered 401 with a Digest challenge again with Authorization: Digest username=admin (and root), nothing else: served means the credentials aren't checked. GET requests only. It runs at the safe level.

## References

- [Tenable - Appweb authentication bypass (CVE-2018-8715)](https://www.tenable.com/security/research/tra-2018-04)
- [CWE-287](https://cwe.mitre.org/data/definitions/287.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
