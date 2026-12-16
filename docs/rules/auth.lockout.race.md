---
layout: doc
title: "Lockout Counter Beaten by Attempts Sent Together"
permalink: /rules/auth.lockout.race/
section: reference
rule: auth.lockout.race
description: "Wrong passwords sent one at a time locked the account, but more of them, sent at once, didn't: the site checks how many attempts an account has had, then counts the new one, and attempts that arrive together all pass the check before any is counted (a race condition)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.lockout.race</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/362.html">CWE-362</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/307.html">CWE-307</a></p>

## What it means

Wrong passwords sent one at a time locked the account, but more of them, sent at once, didn't: the site checks how many attempts an account has had, then counts the new one, and attempts that arrive together all pass the check before any is counted (a race condition). Whoever guesses passwords in bursts guesses without limit, however low the lockout's threshold.

## How to fix it

Count the attempt and check the count in one step that attempts made at the same time can't both pass (an atomic increment, or a row lock, before the password is checked), and check the count before the password.

## How yawast finds it

The [`auth.lockout`](/checks/#auth.lockout) check (Account lockout): With an account the scan registered, sends wrong passwords at once, then one at a time, then the right one, and reports it still signing in: no lockout after 10 attempts, or none for attempts sent together. When the account locks, signs in with a made-up client address in X-Forwarded-For and the like, and reports that lifting the lock. Needs register. It runs at the intrusive level.

## References

- [PortSwigger - Race conditions (limit overrun)](https://portswigger.net/web-security/race-conditions)
- [OWASP - Blocking Brute Force Attacks](https://owasp.org/www-community/controls/Blocking_Brute_Force_Attacks)
- [CWE-362](https://cwe.mitre.org/data/definitions/362.html)
- [CWE-307](https://cwe.mitre.org/data/definitions/307.html)

## Related findings

- [Lockout Lifted by a Client Address Header](/rules/auth.lockout.header-bypass/) (`auth.lockout.header-bypass`)
- [No Lockout After Repeated Wrong Passwords](/rules/auth.lockout.missing/) (`auth.lockout.missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
