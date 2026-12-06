---
layout: doc
title: "CSRF Token Not Validated"
permalink: /rules/http.csrf.token-not-validated/
section: reference
rule: http.csrf.token-not-validated
description: "A POST form carries an anti-CSRF token, but the server accepts the form with the token altered or removed: submissions answered the same as with the real token."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.csrf.token-not-validated</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/352.html">CWE-352</a></p>

## What it means

A POST form carries an anti-CSRF token, but the server accepts the form with the token altered or removed: submissions answered the same as with the real token. The token protects nothing, so another site can submit the form in a signed-in user's browser, as the user, unless the session cookie's SameSite attribute stops it. The finding says which was accepted: an altered token (never checked), or a missing one (checked only when present).

## How to fix it

Validate the token on every state-changing request, and reject the request when it is missing or doesn't match the one bound to the user's session; most frameworks' CSRF middleware does this when it is enabled for the route. Also set session cookies with SameSite=Lax or Strict.

## How yawast finds it

The [`http.csrf.validation`](/checks/#http.csrf.validation) check (CSRF token validation): Submits POST forms that carry an anti-CSRF token with the real token, an altered one, and none, and reports forms the server accepts either way. It runs at the intrusive level.

## References

- [OWASP Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [CWE-352](https://cwe.mitre.org/data/definitions/352.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
