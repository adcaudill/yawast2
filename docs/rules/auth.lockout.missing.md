---
layout: doc
title: "No Lockout After Repeated Wrong Passwords"
permalink: /rules/auth.lockout.missing/
section: reference
rule: auth.lockout.missing
description: "An account the scan registered signed in with its right password after 11 wrong ones in a row: the site doesn't lock an account after 10 failed attempts, so passwords can be guessed one after another (and leaked ones tried)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.lockout.missing</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/307.html">CWE-307</a></p>

## What it means

An account the scan registered signed in with its right password after 11 wrong ones in a row: the site doesn't lock an account after 10 failed attempts, so passwords can be guessed one after another (and leaked ones tried). PCI DSS (requirement 8.3.4) requires locking an account after no more than 10 attempts, for at least 30 minutes or until an administrator unlocks it.

## How to fix it

Lock an account (or require a second factor, or slow sign-in attempts sharply) after no more than 10 failed attempts, for at least 30 minutes, and tell its owner.

## How yawast finds it

The [`auth.lockout`](/checks/#auth.lockout) check (Account lockout): With an account the scan registered, sends wrong passwords at once, then one at a time, then the right one, and reports it still signing in: no lockout after 10 attempts, or none for attempts sent together. When the account locks, signs in with a made-up client address in X-Forwarded-For and the like, and reports that lifting the lock. Needs register. It runs at the intrusive level.

## References

- [OWASP - Blocking Brute Force Attacks](https://owasp.org/www-community/controls/Blocking_Brute_Force_Attacks)
- [CWE-307](https://cwe.mitre.org/data/definitions/307.html)

## Related findings

- [Lockout Lifted by a Client Address Header](/rules/auth.lockout.header-bypass/) (`auth.lockout.header-bypass`)
- [Lockout Counter Beaten by Attempts Sent Together](/rules/auth.lockout.race/) (`auth.lockout.race`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
