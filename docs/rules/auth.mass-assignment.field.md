---
layout: doc
title: "Mass Assignment"
permalink: /rules/auth.mass-assignment.field/
section: reference
rule: auth.mass-assignment.field
description: "An update API saves fields its own page never sends: a field of the record (yawast sets a text field, such as a bio, to a random marker on the scan's own account) is taken from the request and stored, so the API binds whatever the request names to the record instead of an allow-list of the fields the user may change."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.mass-assignment.field</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/915.html">CWE-915</a></p>

## What it means

An update API saves fields its own page never sends: a field of the record (yawast sets a text field, such as a bio, to a random marker on the scan's own account) is taken from the request and stored, so the API binds whatever the request names to the record instead of an allow-list of the fields the user may change. A request can then set any of the record's fields, which often include ones that matter, such as a role, an owner, a balance, or whether the account is verified. yawast set the field back afterwards.

## How to fix it

Bind only an explicit allow-list of fields for each action (data transfer objects, strong parameters, or a framework's mass assignment protection), and ignore or reject the rest; never bind a request body to a model directly.

## How yawast finds it

The [`auth.mass-assignment`](/checks/#auth.mass-assignment) check (Mass assignment): On the scan's own account (signed in), adds to a JSON update request a text field the record shows but the page never sends, set to a random marker, checks whether it was saved, and restores it. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V15.3.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)
- [OWASP Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html)
- [CWE-915](https://cwe.mitre.org/data/definitions/915.html)

## Related findings

- [Mass Assignment of Privileges](/rules/auth.mass-assignment.privilege/) (`auth.mass-assignment.privilege`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
