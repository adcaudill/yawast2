---
layout: doc
title: "One Account Reaches Pages the Site Shows Only Another"
permalink: /rules/auth.access.idor/
section: reference
rule: auth.access.idor
description: "A page the site shows only one account (it links it for that account and not for another: that account's record, or a feature of its role) is served the same to a second account that asks for it by its address."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.access.idor</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/639.html">CWE-639</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/862.html">CWE-862</a></p>

## What it means

A page the site shows only one account (it links it for that account and not for another: that account's record, or a feature of its role) is served the same to a second account that asks for it by its address. The server checks that a visitor is signed in, but not that the record is theirs (an insecure direct object reference) or that their role allows it (privilege escalation). Anyone with an account can read other accounts' records, often by counting through ids, or use features meant for administrators.

## How to fix it

Check, on every request for a record, that the signed-in account may see it (owner or role), in the query itself (WHERE owner_id = ?) or in one authorization layer every route uses; prefer unguessable ids as defense in depth, never as the control.

## How yawast finds it

The [`auth.cross-account`](/checks/#auth.cross-account) check (One account's pages reachable by another): With two or more accounts (--login-user2, or the configuration's auth section, each with a role), finds the pages the site shows only one account, and reports those another account with no more access is served the same. It runs at the safe level.

## References

- [OWASP - Insecure Direct Object Reference Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)
- [CWE-639](https://cwe.mitre.org/data/definitions/639.html)
- [CWE-862](https://cwe.mitre.org/data/definitions/862.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
