---
layout: doc
title: "Lockout Lifted by a Client Address Header"
permalink: /rules/auth.lockout.header-bypass/
section: reference
rule: auth.lockout.header-bypass
description: "Locked out after wrong passwords, the account signed in with its right password when the sign-in carried a made-up client address in a header a proxy adds (X-Forwarded-For and the like), and not without it just after: the site keeps its limit on sign-ins by client address, and takes the address from a header the client chooses."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.lockout.header-bypass</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/307.html">CWE-307</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/290.html">CWE-290</a></p>

## What it means

Locked out after wrong passwords, the account signed in with its right password when the sign-in carried a made-up client address in a header a proxy adds (X-Forwarded-For and the like), and not without it just after: the site keeps its limit on sign-ins by client address, and takes the address from a header the client chooses. Whoever guesses passwords sends a new address with each guess, and the limit never applies.

## How to fix it

Take the client's address from a header only when it was set by a proxy of the site's own (the last hop it added, not the first), or from the connection; and keep a limit per account too, not only per address.

## How yawast finds it

The [`auth.lockout`](/checks/#auth.lockout) check (Account lockout): With an account the scan registered, sends wrong passwords at once, then one at a time, then the right one, and reports it still signing in: no lockout after 10 attempts, or none for attempts sent together. When the account locks, signs in with a made-up client address in X-Forwarded-For and the like, and reports that lifting the lock. Needs register. It runs at the intrusive level.

## References

- [OWASP - Blocking Brute Force Attacks](https://owasp.org/www-community/controls/Blocking_Brute_Force_Attacks)
- [MDN - X-Forwarded-For (security and privacy concerns)](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Forwarded-For)
- [CWE-307](https://cwe.mitre.org/data/definitions/307.html)
- [CWE-290](https://cwe.mitre.org/data/definitions/290.html)

## Related findings

- [No Lockout After Repeated Wrong Passwords](/rules/auth.lockout.missing/) (`auth.lockout.missing`)
- [Lockout Counter Beaten by Attempts Sent Together](/rules/auth.lockout.race/) (`auth.lockout.race`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
