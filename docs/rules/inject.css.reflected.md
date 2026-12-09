---
layout: doc
title: "CSS Injection (Reflected)"
permalink: /rules/inject.css.reflected/
section: reference
rule: inject.css.reflected
description: "A request parameter controls CSS on the page: declarations in a style attribute, rules in a style element, or the URL of an imported style sheet."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.css.reflected</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/74.html">CWE-74</a></p>

## What it means

A request parameter controls CSS on the page: declarations in a style attribute, rules in a style element, or the URL of an imported style sheet. HTML encoding doesn't prevent it (semicolons and braces are not HTML), so it is common in templates that stop cross-site scripting. A crafted link can overlay the page with the attacker's content, load images that report the visit, and, with attribute selectors that request a URL for each matching character, read values from the page such as anti-CSRF tokens. The evidence records the context (style-attribute, style-element, stylesheet-import) and the response.

## How to fix it

Don't build CSS from input. Where a value must vary, accept it from an allowlist (a color name or hex code, a value from a fixed set), and never take a style sheet's URL from the request. A Content-Security- Policy with a restrictive style-src and img-src limits what injected CSS can load.

## How yawast finds it

The [`inject.xss`](/checks/#inject.xss) check (Reflected cross-site scripting): Reflects a marker through each parameter, determines the HTML context, and confirms that context-appropriate markup is reflected without encoding; where script can't be injected, confirms control of CSS, a link, a form's action, or the base URL. It runs at the safe level.

## References

- [PortSwigger - CSS injection (reflected)](https://portswigger.net/kb/issues/00501300_css-injection-reflected)
- [OWASP WSTG - Testing for CSS Injection](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/05-Testing_for_CSS_Injection)
- [CWE-74](https://cwe.mitre.org/data/definitions/74.html)

## Related findings

- [Form Action Hijacking of a Password Form (Reflected)](/rules/inject.form-action.credentials/) (`inject.form-action.credentials`)
- [Form Action Hijacking (Reflected)](/rules/inject.form-action.reflected/) (`inject.form-action.reflected`)
- [Link Manipulation (Reflected)](/rules/inject.link.reflected/) (`inject.link.reflected`)
- [Reflected Cross-Site Scripting](/rules/inject.xss.reflected/) (`inject.xss.reflected`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
