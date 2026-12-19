---
layout: doc
title: "JSON API Accepts Cross-Site Requests (text/plain)"
permalink: /rules/http.csrf.json-as-text/
section: reference
rule: http.csrf.json-as-text
description: "An API the site's own pages call with JSON, authenticated by the browser's cookies, answered the same request sent with Content-Type text/plain from another site's Origin, as a form on any site can send it, as it answers the JSON (and differently without the cookies)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.csrf.json-as-text</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/352.html">CWE-352</a></p>

## What it means

An API the site's own pages call with JSON, authenticated by the browser's cookies, answered the same request sent with Content-Type text/plain from another site's Origin, as a form on any site can send it, as it answers the JSON (and differently without the cookies). A JSON content type can't be sent cross-site without the server's leave, which such an API relies on for CSRF protection; reading JSON whatever its type removes it (FastAPI before 0.65.2, CVE-2021-32677). Any page a signed-in user visits can make the request as them, where the browser sends the cookies cross-site (SameSite=None, or browsers that don't default to Lax).

## How to fix it

Refuse request bodies whose Content-Type isn't application/json (update FastAPI to 0.65.2 or later), require an anti-CSRF token or a custom header on state-changing requests, and set session cookies SameSite=Lax or Strict.

## How yawast finds it

The [`http.csrf.validation`](/checks/#http.csrf.validation) check (CSRF token validation): Submits POST forms that carry an anti-CSRF token with the real token, an altered one, and none, and replays the site's own state-changing requests that carry a token in a header with the header altered, and as a cross-site form would send them; replays JSON requests a cookie authenticates as a cross-site form could send them (text/plain); and reports forms the server accepts either way. It runs at the intrusive level.

## References

- [OWASP - Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [NVD - CVE-2021-32677](https://nvd.nist.gov/vuln/detail/CVE-2021-32677)
- [CWE-352](https://cwe.mitre.org/data/definitions/352.html)

## Related findings

- [CSRF Token Header Not Validated](/rules/http.csrf.header-not-validated/) (`http.csrf.header-not-validated`)
- [CSRF Token Not Validated](/rules/http.csrf.token-not-validated/) (`http.csrf.token-not-validated`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
