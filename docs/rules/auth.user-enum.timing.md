---
layout: doc
title: "User Enumeration via Response Timing"
permalink: /rules/auth.user-enum.timing/
section: reference
rule: auth.user-enum.timing
description: "A login or password-reset form takes measurably longer for existing accounts (typically because a password hash is only computed for them), letting attackers determine which usernames are valid."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.user-enum.timing</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/208.html">CWE-208</a></p>

## What it means

A login or password-reset form takes measurably longer for existing accounts (typically because a password hash is only computed for them), letting attackers determine which usernames are valid.

## How to fix it

Perform the same work for every request, for example by verifying against a dummy password hash when the account does not exist.

## How yawast finds it

The [`auth.user-enum`](/checks/#auth.user-enum) check (User enumeration): Submits login and password-reset forms with likely and impossible usernames and compares responses and response times. It runs at the intrusive level.

## References

- [CWE-208](https://cwe.mitre.org/data/definitions/208.html)

## Related findings

- [User Enumeration via Response Differences](/rules/auth.user-enum.response/) (`auth.user-enum.response`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
