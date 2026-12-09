---
layout: doc
title: "Form Action Hijacking (Reflected)"
permalink: /rules/inject.form-action.reflected/
section: reference
rule: inject.form-action.reflected
description: "A request parameter controls the URL a form submits to, and another site's URL is accepted."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.form-action.reflected</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/601.html">CWE-601</a></p>

## What it means

A request parameter controls the URL a form submits to, and another site's URL is accepted. A crafted link makes the form send what the victim enters, and any anti-CSRF token in it, to the attacker. Browser autofill can fill the form without the victim typing.

## How to fix it

Hard-code form actions. Where a form must continue to a destination from the request, submit to the site itself and carry the destination in a field, accepting only the site's own paths. A Content-Security- Policy form-action directive limits where forms can submit.

## How yawast finds it

The [`inject.xss`](/checks/#inject.xss) check (Reflected cross-site scripting): Reflects a marker through each parameter, determines the HTML context, and confirms that context-appropriate markup is reflected without encoding; where script can't be injected, confirms control of CSS, a link, a form's action, or the base URL. It runs at the safe level.

## References

- [PortSwigger - Form action hijacking (reflected)](https://portswigger.net/kb/issues/00501500_form-action-hijacking-reflected)
- [CWE-601](https://cwe.mitre.org/data/definitions/601.html)

## Related findings

- [CSS Injection (Reflected)](/rules/inject.css.reflected/) (`inject.css.reflected`)
- [Form Action Hijacking of a Password Form (Reflected)](/rules/inject.form-action.credentials/) (`inject.form-action.credentials`)
- [Link Manipulation (Reflected)](/rules/inject.link.reflected/) (`inject.link.reflected`)
- [Reflected Cross-Site Scripting](/rules/inject.xss.reflected/) (`inject.xss.reflected`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
