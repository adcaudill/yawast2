---
layout: doc
title: "CSRF Token Header Not Validated"
permalink: /rules/http.csrf.header-not-validated/
section: reference
rule: http.csrf.header-not-validated
description: "A request the site's scripts send carries an anti-CSRF token in a header (such as X-CSRF-Token), but the server accepts it with the token altered: it doesn't check the value."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.csrf.header-not-validated</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/352.html">CWE-352</a></p>

## What it means

A request the site's scripts send carries an anti-CSRF token in a header (such as X-CSRF-Token), but the server accepts it with the token altered: it doesn't check the value. The request is still protected while the server requires the header, since another site can't send a custom header without the server's approval (a CORS preflight), and it isn't accepted as a cross-site form would send it. But the protection rests on that alone: a CORS policy that trusts other origins with credentials, or a change that stops requiring the header, leaves no protection.

## How to fix it

Check the token's value against the one bound to the user's session (or, for the double-submit pattern, against the cookie), and reject requests where it's missing or wrong.

## How yawast finds it

The [`http.csrf.validation`](/checks/#http.csrf.validation) check (CSRF token validation): Submits POST forms that carry an anti-CSRF token with the real token, an altered one, and none, and replays the site's own state-changing requests that carry a token in a header with the header altered, and as a cross-site form would send them; replays JSON requests a cookie authenticates as a cross-site form could send them (text/plain); and reports forms the server accepts either way. It runs at the intrusive level.

## References

- [OWASP Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [CWE-352](https://cwe.mitre.org/data/definitions/352.html)

## Related findings

- [JSON API Accepts Cross-Site Requests (text/plain)](/rules/http.csrf.json-as-text/) (`http.csrf.json-as-text`)
- [CSRF Token Not Validated](/rules/http.csrf.token-not-validated/) (`http.csrf.token-not-validated`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
