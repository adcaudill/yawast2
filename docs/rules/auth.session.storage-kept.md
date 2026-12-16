---
layout: doc
title: "Token Left in Browser Storage After Signing Out"
permalink: /rules/auth.session.storage-kept/
section: reference
rule: auth.session.storage-kept
description: "After signing out, the browser still holds a token the site kept in localStorage or sessionStorage while signed in: the session's own token, or a JSON Web Token."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.session.storage-kept</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/613.html">CWE-613</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/922.html">CWE-922</a></p>

## What it means

After signing out, the browser still holds a token the site kept in localStorage or sessionStorage while signed in: the session's own token, or a JSON Web Token. Signing out should leave nothing on the device that signs in again. Whoever uses the browser next (on a shared or public computer), malware, or any script that runs on the site can read it, and where the server hasn't ended the session too (auth.session.logout), use it. Only tokens are reported: names and preferences an app keeps on purpose aren't.

## How to fix it

Remove the site's tokens and signed-in data from localStorage and sessionStorage when the user signs out, in the sign-out code, and send Clear-Site-Data: "cookies", "storage" with the sign-out response so the browser clears them even if the script doesn't run. Prefer an HttpOnly cookie to browser storage for tokens.

## How yawast finds it

The [`auth.sessions`](/checks/#auth.sessions) check (Session handling): Signs in again, in a session of its own, and checks that signing in issues a new session ID (session fixation), that signing out ends the session on the server, and that it leaves no token (nor, signed in, the password) in the browser's storage. Needs --login-user. It runs at the safe level.

## References

- [OWASP ASVS 5.0 - V14.3.1 Client-side Data Protection](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)
- [MDN - Clear-Site-Data](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Clear-Site-Data)
- [OWASP HTML5 Security Cheat Sheet - Local Storage](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#local-storage)
- [CWE-613](https://cwe.mitre.org/data/definitions/613.html)
- [CWE-922](https://cwe.mitre.org/data/definitions/922.html)

## Related findings

- [Session Fixation](/rules/auth.session.fixation/) (`auth.session.fixation`)
- [Session Still Valid After Signing Out](/rules/auth.session.logout/) (`auth.session.logout`)
- [No Sign-Out Control on Signed-In Pages](/rules/auth.session.no-sign-out/) (`auth.session.no-sign-out`)
- [Password Kept in Browser Storage](/rules/auth.session.password-in-storage/) (`auth.session.password-in-storage`)
- [Session Token Kept in Browser Storage](/rules/auth.session.token-in-storage/) (`auth.session.token-in-storage`)
- [WebSocket Still Takes the Session After Sign-out](/rules/auth.session.websocket-after-sign-out/) (`auth.session.websocket-after-sign-out`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
