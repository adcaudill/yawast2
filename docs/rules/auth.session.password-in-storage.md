---
layout: doc
title: "Password Kept in Browser Storage"
permalink: /rules/auth.session.password-in-storage/
section: reference
rule: auth.session.password-in-storage
description: "While signed in, the site keeps the account's password in localStorage or sessionStorage (as it is, or URL or Base64 encoded, alone or inside a stored object)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.session.password-in-storage</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/922.html">CWE-922</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/312.html">CWE-312</a></p>

## What it means

While signed in, the site keeps the account's password in localStorage or sessionStorage (as it is, or URL or Base64 encoded, alone or inside a stored object). Any script that runs on the site can read browser storage (an XSS flaw, or a compromised third-party library), and localStorage outlives the session on a shared computer; the password, unlike a session, works anywhere and for as long as it's unchanged.

## How to fix it

Never keep the password in the browser after signing in: trade it for a session (an HttpOnly cookie), and for "remember me" use a separate, revocable token.

## How yawast finds it

The [`auth.sessions`](/checks/#auth.sessions) check (Session handling): Signs in again, in a session of its own, and checks that signing in issues a new session ID (session fixation), that signing out ends the session on the server, and that it leaves no token (nor, signed in, the password) in the browser's storage. Needs --login-user. It runs at the safe level.

## References

- [OWASP ASVS 5.0 - V14.3.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)
- [OWASP HTML5 Security Cheat Sheet - Local Storage](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#local-storage)
- [CWE-922](https://cwe.mitre.org/data/definitions/922.html)
- [CWE-312](https://cwe.mitre.org/data/definitions/312.html)

## Related findings

- [Session Fixation](/rules/auth.session.fixation/) (`auth.session.fixation`)
- [Session Still Valid After Signing Out](/rules/auth.session.logout/) (`auth.session.logout`)
- [No Sign-Out Control on Signed-In Pages](/rules/auth.session.no-sign-out/) (`auth.session.no-sign-out`)
- [Token Left in Browser Storage After Signing Out](/rules/auth.session.storage-kept/) (`auth.session.storage-kept`)
- [Session Token Kept in Browser Storage](/rules/auth.session.token-in-storage/) (`auth.session.token-in-storage`)
- [WebSocket Still Takes the Session After Sign-out](/rules/auth.session.websocket-after-sign-out/) (`auth.session.websocket-after-sign-out`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
