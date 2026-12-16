---
layout: doc
title: "Session Fixation"
permalink: /rules/auth.session.fixation/
section: reference
rule: auth.session.fixation
description: "Signing in keeps the session ID the browser already had: the cookies set before signing in keep their values, and sent alone they are signed in."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.session.fixation</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/384.html">CWE-384</a></p>

## What it means

Signing in keeps the session ID the browser already had: the cookies set before signing in keep their values, and sent alone they are signed in. Anyone who can plant a session ID in a victim's browser before they sign in (through a link, a cookie set by a less trusted subdomain, or a shared computer) then shares the victim's signed-in session.

## How to fix it

Issue a new session ID when the user signs in (and when their privileges change), and end the old one. Most frameworks do this with one call, such as session.regenerate(), session_regenerate_id(true), or HttpServletRequest.changeSessionId().

## How yawast finds it

The [`auth.sessions`](/checks/#auth.sessions) check (Session handling): Signs in again, in a session of its own, and checks that signing in issues a new session ID (session fixation), that signing out ends the session on the server, and that it leaves no token (nor, signed in, the password) in the browser's storage. Needs --login-user. It runs at the safe level.

## References

- [OWASP Session Management Cheat Sheet - Renew the session ID after any privilege level change](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#renew-the-session-id-after-any-privilege-level-change)
- [CWE-384](https://cwe.mitre.org/data/definitions/384.html)

## Related findings

- [Session Still Valid After Signing Out](/rules/auth.session.logout/) (`auth.session.logout`)
- [No Sign-Out Control on Signed-In Pages](/rules/auth.session.no-sign-out/) (`auth.session.no-sign-out`)
- [Password Kept in Browser Storage](/rules/auth.session.password-in-storage/) (`auth.session.password-in-storage`)
- [Token Left in Browser Storage After Signing Out](/rules/auth.session.storage-kept/) (`auth.session.storage-kept`)
- [Session Token Kept in Browser Storage](/rules/auth.session.token-in-storage/) (`auth.session.token-in-storage`)
- [WebSocket Still Takes the Session After Sign-out](/rules/auth.session.websocket-after-sign-out/) (`auth.session.websocket-after-sign-out`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
