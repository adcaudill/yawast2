---
layout: doc
title: "No Sign-Out Control on Signed-In Pages"
permalink: /rules/auth.session.no-sign-out/
section: reference
rule: auth.session.no-sign-out
description: "yawast found no way to sign out on the pages a signed-in user lands on (no link or button labeled sign out, log out, or log off, in the rendered page)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.session.no-sign-out</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/613.html">CWE-613</a></p>

## What it means

yawast found no way to sign out on the pages a signed-in user lands on (no link or button labeled sign out, log out, or log off, in the rendered page). Users who can't find how to sign out leave sessions open, on shared and public computers too. OWASP ASVS asks for easy and visible access to sign-out on every page that needs authentication (V7.4.4). Tentative: a control behind a menu, or labeled another way (an icon alone), isn't recognized.

## How to fix it

Put a clearly labeled sign-out link or button on every signed-in page (in the header or the account menu), with an accessible name such as "Sign out".

## How yawast finds it

The [`auth.sessions`](/checks/#auth.sessions) check (Session handling): Signs in again, in a session of its own, and checks that signing in issues a new session ID (session fixation), that signing out ends the session on the server, and that it leaves no token (nor, signed in, the password) in the browser's storage. Needs --login-user. It runs at the safe level.

## References

- [OWASP ASVS 5.0 - V7.4.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)
- [CWE-613](https://cwe.mitre.org/data/definitions/613.html)

## Related findings

- [Session Fixation](/rules/auth.session.fixation/) (`auth.session.fixation`)
- [Session Still Valid After Signing Out](/rules/auth.session.logout/) (`auth.session.logout`)
- [Password Kept in Browser Storage](/rules/auth.session.password-in-storage/) (`auth.session.password-in-storage`)
- [Token Left in Browser Storage After Signing Out](/rules/auth.session.storage-kept/) (`auth.session.storage-kept`)
- [Session Token Kept in Browser Storage](/rules/auth.session.token-in-storage/) (`auth.session.token-in-storage`)
- [WebSocket Still Takes the Session After Sign-out](/rules/auth.session.websocket-after-sign-out/) (`auth.session.websocket-after-sign-out`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
