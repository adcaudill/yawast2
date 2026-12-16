---
layout: doc
title: "WebSocket Still Takes the Session After Sign-out"
permalink: /rules/auth.session.websocket-after-sign-out/
section: reference
rule: auth.session.websocket-after-sign-out
description: "After signing out, the site's pages refuse the old session, and its WebSocket opened with the same cookie still answers as it did signed in."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.session.websocket-after-sign-out</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/613.html">CWE-613</a></p>

## What it means

After signing out, the site's pages refuse the old session, and its WebSocket opened with the same cookie still answers as it did signed in. The socket checks the cookie's form (its signature), not the session on the server: a cookie stolen, or left on a shared computer, keeps working on the socket after its owner signed out.

## How to fix it

Look the session up on every socket connection, as the pages do, and close the sockets of a session when it ends (sign-out, password change, expiry).

## How yawast finds it

The [`auth.sessions`](/checks/#auth.sessions) check (Session handling): Signs in again, in a session of its own, and checks that signing in issues a new session ID (session fixation), that signing out ends the session on the server, and that it leaves no token (nor, signed in, the password) in the browser's storage. Needs --login-user. It runs at the safe level.

## References

- [OWASP - Session Management Cheat Sheet (session expiration)](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#session-expiration)
- [CWE-613](https://cwe.mitre.org/data/definitions/613.html)

## Related findings

- [Session Fixation](/rules/auth.session.fixation/) (`auth.session.fixation`)
- [Session Still Valid After Signing Out](/rules/auth.session.logout/) (`auth.session.logout`)
- [No Sign-Out Control on Signed-In Pages](/rules/auth.session.no-sign-out/) (`auth.session.no-sign-out`)
- [Password Kept in Browser Storage](/rules/auth.session.password-in-storage/) (`auth.session.password-in-storage`)
- [Token Left in Browser Storage After Signing Out](/rules/auth.session.storage-kept/) (`auth.session.storage-kept`)
- [Session Token Kept in Browser Storage](/rules/auth.session.token-in-storage/) (`auth.session.token-in-storage`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
