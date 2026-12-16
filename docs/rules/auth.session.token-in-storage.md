---
layout: doc
title: "Session Token Kept in Browser Storage"
permalink: /rules/auth.session.token-in-storage/
section: reference
rule: auth.session.token-in-storage
description: "While signed in, the site keeps a token in localStorage or sessionStorage: the session's own cookie value or bearer token, or a JSON Web Token."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.session.token-in-storage</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/922.html">CWE-922</a></p>

## What it means

While signed in, the site keeps a token in localStorage or sessionStorage: the session's own cookie value or bearer token, or a JSON Web Token. Any script that runs on the site can read browser storage (an XSS flaw, or a compromised third-party library), and send the token away to use the session elsewhere; an HttpOnly cookie is out of scripts' reach. OWASP's HTML5 Security Cheat Sheet advises against keeping session identifiers in local storage. (OWASP ASVS V14.3.3 allows session tokens in browser storage; this is the cheat sheet's stricter advice.)

## How to fix it

Keep session tokens in HttpOnly, Secure, SameSite cookies, with a backend-for-frontend for APIs that need a bearer token; if a token must live in the browser, keep it in memory, short-lived, and never in Web Storage.

## How yawast finds it

The [`auth.sessions`](/checks/#auth.sessions) check (Session handling): Signs in again, in a session of its own, and checks that signing in issues a new session ID (session fixation), that signing out ends the session on the server, and that it leaves no token (nor, signed in, the password) in the browser's storage. Needs --login-user. It runs at the safe level.

## References

- [OWASP HTML5 Security Cheat Sheet - Local Storage](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#local-storage)
- [CWE-922](https://cwe.mitre.org/data/definitions/922.html)

## Related findings

- [Session Fixation](/rules/auth.session.fixation/) (`auth.session.fixation`)
- [Session Still Valid After Signing Out](/rules/auth.session.logout/) (`auth.session.logout`)
- [No Sign-Out Control on Signed-In Pages](/rules/auth.session.no-sign-out/) (`auth.session.no-sign-out`)
- [Password Kept in Browser Storage](/rules/auth.session.password-in-storage/) (`auth.session.password-in-storage`)
- [Token Left in Browser Storage After Signing Out](/rules/auth.session.storage-kept/) (`auth.session.storage-kept`)
- [WebSocket Still Takes the Session After Sign-out](/rules/auth.session.websocket-after-sign-out/) (`auth.session.websocket-after-sign-out`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
