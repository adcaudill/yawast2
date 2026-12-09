---
layout: doc
title: "Link Manipulation (Reflected)"
permalink: /rules/inject.link.reflected/
section: reference
rule: inject.link.reflected
description: "A request parameter controls the whole URL of a link or frame on the page, or the document's base URL, and another site's URL is accepted (https://host or //host; refusing javascript: is not enough)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.link.reflected</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/601.html">CWE-601</a></p>

## What it means

A request parameter controls the whole URL of a link or frame on the page, or the document's base URL, and another site's URL is accepted (https://host or //host; refusing javascript: is not enough). A crafted link makes the trusted page send its visitors, or the page's relative links, to the attacker's site, which helps phishing. When the base URL is controlled and the page loads a script by a relative URL, the issue is reported as cross-site scripting instead.

## How to fix it

Accept only paths on the site for links built from input (starting with a single /, not // or /\), or map input to a fixed set of destinations. Never take the base URL from the request.

## How yawast finds it

The [`inject.xss`](/checks/#inject.xss) check (Reflected cross-site scripting): Reflects a marker through each parameter, determines the HTML context, and confirms that context-appropriate markup is reflected without encoding; where script can't be injected, confirms control of CSS, a link, a form's action, or the base URL. It runs at the safe level.

## References

- [CWE-601](https://cwe.mitre.org/data/definitions/601.html)

## Related findings

- [CSS Injection (Reflected)](/rules/inject.css.reflected/) (`inject.css.reflected`)
- [Form Action Hijacking of a Password Form (Reflected)](/rules/inject.form-action.credentials/) (`inject.form-action.credentials`)
- [Form Action Hijacking (Reflected)](/rules/inject.form-action.reflected/) (`inject.form-action.reflected`)
- [Reflected Cross-Site Scripting](/rules/inject.xss.reflected/) (`inject.xss.reflected`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
