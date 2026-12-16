---
layout: doc
title: "Open Redirect After Sign-in"
permalink: /rules/auth.login.open-redirect/
section: reference
rule: auth.login.open-redirect
description: "The sign-in page sends the browser, once signed in, to whatever page a parameter of its URL names (next=, returnUrl=, and the like), another host's included: signed in with the scan's account, the browser went on to a host of yawast's own."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.login.open-redirect</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/601.html">CWE-601</a></p>

## What it means

The sign-in page sends the browser, once signed in, to whatever page a parameter of its URL names (next=, returnUrl=, and the like), another host's included: signed in with the scan's account, the browser went on to a host of yawast's own. A link to the site's real sign-in page, with the parameter set, hands everyone who signs in through it to the attacker's page, which looks like the site and can ask for the password again ("your session expired"), a code, or a payment. People trust a link to the real sign-in page, and filters do too.

## How to fix it

Accept only paths on the site for the page to go to after sign-in: a value that starts with a single "/" and not "//" or "/\", parsed, with no scheme or host; or keep the page in the session rather than the URL. Fall back to the home page for anything else.

## How yawast finds it

The [`auth.login-redirect`](/checks/#auth.login-redirect) check (Redirect after sign-in): Signs the scan's account in at the sign-in page with next=, returnUrl=, and the like (the page's own first) pointing at the site, then at another host: the browser sent there once signed in is an open redirect after sign-in. The other host is made up; nothing is contacted. It runs at the safe level.

## References

- [OWASP - Unvalidated Redirects and Forwards Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)
- [CWE-601](https://cwe.mitre.org/data/definitions/601.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
