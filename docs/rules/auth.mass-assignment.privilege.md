---
layout: doc
title: "Mass Assignment of Privileges"
permalink: /rules/auth.mass-assignment.privilege/
section: reference
rule: auth.mass-assignment.privilege
description: "An update API lets a user grant themselves rights: a field the page never sends that controls what the account may do (a role, an is_admin flag) was taken from the request and stored when yawast raised it on the scan's own account, at --level dangerous."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.mass-assignment.privilege</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/915.html">CWE-915</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/269.html">CWE-269</a></p>

## What it means

An update API lets a user grant themselves rights: a field the page never sends that controls what the account may do (a role, an is_admin flag) was taken from the request and stored when yawast raised it on the scan's own account, at --level dangerous. Any user can make themselves an administrator. yawast set the field back afterwards.

## How to fix it

Bind only an allow-list of the fields the user may change, and change roles and permissions only through an administrator's function that checks the caller's rights.

## How yawast finds it

The [`auth.mass-assignment`](/checks/#auth.mass-assignment) check (Mass assignment): On the scan's own account (signed in), adds to a JSON update request a text field the record shows but the page never sends, set to a random marker, checks whether it was saved, and restores it. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V8.2.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)
- [OWASP API Security Top 10 - Broken Object Property Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/)
- [CWE-915](https://cwe.mitre.org/data/definitions/915.html)
- [CWE-269](https://cwe.mitre.org/data/definitions/269.html)

## Related findings

- [Mass Assignment](/rules/auth.mass-assignment.field/) (`auth.mass-assignment.field`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
