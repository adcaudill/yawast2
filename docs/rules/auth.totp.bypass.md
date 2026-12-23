---
layout: doc
title: "Two-Factor Authentication Bypassed"
permalink: /rules/auth.totp.bypass/
section: reference
rule: auth.totp.bypass
description: "After the password, before the second factor (an authenticator's code, an emailed one, or a security key), the browser already reached what only a signed-in user is served: pages, or API calls, with the cookies or a token the site had given it by then."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.totp.bypass</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/287.html">CWE-287</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/308.html">CWE-308</a></p>

## What it means

After the password, before the second factor (an authenticator's code, an emailed one, or a security key), the browser already reached what only a signed-in user is served: pages, or API calls, with the cookies or a token the site had given it by then. The site asks for the second factor but doesn't wait for it. Anyone with the password (phished, reused, or leaked) gets in without it.

## How to fix it

Keep a session that has passed the password but not the second factor in a separate, limited state, and allow it only the code prompt until the code is verified; issue the signed-in session only then.

## How yawast finds it

The [`auth.mfa-bypass`](/checks/#auth.mfa-bypass) check (Access before the second factor): With an account that signs in with a second factor (an authenticator app, an emailed code, or a security key): signs in with the password, stops where the second factor is asked for, and asks for pages and API calls only a signed-in user is served, with the cookies and tokens the site had given by then. It runs at the safe level.

## References

- [OWASP Multifactor Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- [CWE-287](https://cwe.mitre.org/data/definitions/287.html)
- [CWE-308](https://cwe.mitre.org/data/definitions/308.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
