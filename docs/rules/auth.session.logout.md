---
layout: doc
title: "Session Still Valid After Signing Out"
permalink: /rules/auth.session.logout/
section: reference
rule: auth.session.logout
description: "After signing out, the session from before still works: signing out cleared it from the browser, but the server didn't end it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.session.logout</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/613.html">CWE-613</a></p>

## What it means

After signing out, the session from before still works: signing out cleared it from the browser, but the server didn't end it. Anyone who has a copy of the session cookie or token (from a shared or stolen device, a proxy log, malware, or an XSS bug) keeps access, and users have no way to end a session they suspect has leaked. Stateless tokens, such as JSON Web Tokens checked only by their signature, behave this way unless the server keeps a list of revoked ones.

## How to fix it

End the session on the server when the user signs out: delete it from the session store, or, for tokens, record it as revoked until it expires, and keep token lifetimes short. Also offer a way to sign out every session.

## How yawast finds it

The [`auth.sessions`](/checks/#auth.sessions) check (Session handling): Signs in again, in a session of its own, and checks that signing in issues a new session ID (session fixation), that signing out ends the session on the server, and that it leaves no token (nor, signed in, the password) in the browser's storage. Needs --login-user. It runs at the safe level.

## References

- [OWASP Session Management Cheat Sheet - Manual session expiration](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#manual-session-expiration)
- [CWE-613](https://cwe.mitre.org/data/definitions/613.html)

## Related findings

- [Session Fixation](/rules/auth.session.fixation/) (`auth.session.fixation`)
- [No Sign-Out Control on Signed-In Pages](/rules/auth.session.no-sign-out/) (`auth.session.no-sign-out`)
- [Password Kept in Browser Storage](/rules/auth.session.password-in-storage/) (`auth.session.password-in-storage`)
- [Token Left in Browser Storage After Signing Out](/rules/auth.session.storage-kept/) (`auth.session.storage-kept`)
- [Session Token Kept in Browser Storage](/rules/auth.session.token-in-storage/) (`auth.session.token-in-storage`)
- [WebSocket Still Takes the Session After Sign-out](/rules/auth.session.websocket-after-sign-out/) (`auth.session.websocket-after-sign-out`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
