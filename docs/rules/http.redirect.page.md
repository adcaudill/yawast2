---
layout: doc
title: "Redirect Carries a Page (Execution After Redirect)"
permalink: /rules/http.redirect.page/
section: reference
rule: http.redirect.page
description: "A redirect's body is a whole page: the application rendered it, then sent a redirect instead of stopping."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.redirect.page</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/698.html">CWE-698</a></p>

## What it means

A redirect's body is a whole page: the application rendered it, then sent a redirect instead of stopping. A browser follows the redirect and never shows the body, but anyone reading the response (a script, a proxy, curl) gets the page. Where the redirect goes to a sign-in page, an access check redirects without stopping the request, and the page it was meant to protect is sent anyway (and any action the request asked for may have been carried out).

## How to fix it

Stop processing the request once a redirect is sent (return after header("Location: ...") in PHP, after Response.Redirect(url, false), and in custom access checks), so the redirect's body is empty or a short link.

## How yawast finds it

The [`http.redirect-body`](/checks/#http.redirect-body) check (Redirects that carry a page): Finds redirects whose body is a whole page (execution after redirect): firm where the redirect goes to a sign-in page, as a missing stop after an access check. No requests of its own. It runs at the passive level.

## References

- [OWASP - Execution After Redirect (EAR)](https://owasp.org/www-community/attacks/Execution_After_Redirect_(EAR))
- [CWE-698](https://cwe.mitre.org/data/definitions/698.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
