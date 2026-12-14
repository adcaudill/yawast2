---
layout: doc
title: "Default Credentials Accepted"
permalink: /rules/auth.default-credentials/
section: reference
rule: auth.default-credentials
description: "A sign-in form accepted a default account: a product's documented default (such as Grafana's admin/admin), or a generic one installers and appliances ship with (admin/admin, administrator/administrator, root/root, test/test, guest/guest)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.default-credentials</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1392.html">CWE-1392</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/798.html">CWE-798</a></p>

## What it means

A sign-in form accepted a default account: a product's documented default (such as Grafana's admin/admin), or a generic one installers and appliances ship with (admin/admin, administrator/administrator, root/root, test/test, guest/guest). These lists are public and are among the first things attackers try, so anyone can sign in with that account's rights, often an administrator's. yawast confirmed the sign-in (the page it led to showed a sign-out control that the same page without the session didn't, and no password form), then signed that session out and did nothing else with it.

## How to fix it

Change the account's password to a strong, unique one now, or disable the account, and check its activity for sign-ins you don't recognize. Make installation require a new password instead of shipping one, and apply the same rule to every appliance and service account.

## How yawast finds it

The [`auth.default-credentials`](/checks/#auth.default-credentials) check (Default credentials): Tries a product's documented default account, where the sign-in page names it, and a few generic ones (admin/admin, administrator/administrator, root/root, test/test, guest/guest) on the site's sign-in forms, one guess per account, within a budget shared with user enumeration that stays under account lockout. A sign-in is confirmed, then signed out. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V6.3.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md)
- [OWASP Testing Guide - Testing for Default Credentials](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/02-Testing_for_Default_Credentials)
- [CWE-1392](https://cwe.mitre.org/data/definitions/1392.html)
- [CWE-798](https://cwe.mitre.org/data/definitions/798.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
