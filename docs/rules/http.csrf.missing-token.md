---
layout: doc
title: "Form Without CSRF Protection"
permalink: /rules/http.csrf.missing-token/
section: reference
rule: http.csrf.missing-token
description: "A POST form has no anti-CSRF token, and the site's session cookies are sent on cross-site requests (a session-like cookie has no SameSite=Lax or Strict, and only some browsers default to Lax)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.csrf.missing-token</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/352.html">CWE-352</a></p>

## What it means

A POST form has no anti-CSRF token, and the site's session cookies are sent on cross-site requests (a session-like cookie has no SameSite=Lax or Strict, and only some browsers default to Lax). Another site can submit the form in a signed-in user's browser, as the user. Detection is by field names and values, so a token under an unusual name, or a protection by header, may be missed (tentative confidence).

## How to fix it

Add a per-session or per-request token to state-changing forms (most frameworks do this when enabled), and set session cookies with SameSite=Lax or Strict.

## How yawast finds it

The [`http.csrf`](/checks/#http.csrf) check (Cross-site request forgery): Reports POST forms without an anti-CSRF token when the site's session cookies are sent on cross-site requests (no SameSite=Lax or Strict). It runs at the passive level.

## References

- [OWASP Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [CWE-352](https://cwe.mitre.org/data/definitions/352.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
