---
layout: doc
title: "Form Action Hijacking of a Password Form (Reflected)"
permalink: /rules/inject.form-action.credentials/
section: reference
rule: inject.form-action.credentials
description: "A request parameter controls the URL a form with a password field submits to, and another site's URL is accepted: a crafted link makes the site's own sign-in (or password change) form send the password to the attacker, on the real site's page, where users and password managers trust it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.form-action.credentials</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/601.html">CWE-601</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/522.html">CWE-522</a></p>

## What it means

A request parameter controls the URL a form with a password field submits to, and another site's URL is accepted: a crafted link makes the site's own sign-in (or password change) form send the password to the attacker, on the real site's page, where users and password managers trust it.

## How to fix it

Hard-code form actions. Where a form must continue to a destination from the request, submit to the site itself and carry the destination in a field, accepting only the site's own paths. A Content-Security- Policy form-action directive limits where forms can submit.

## How yawast finds it

The [`inject.xss`](/checks/#inject.xss) check (Reflected cross-site scripting): Reflects a marker through each parameter, determines the HTML context, and confirms that context-appropriate markup is reflected without encoding; where script can't be injected, confirms control of CSS, a link, a form's action, or the base URL. It runs at the safe level.

## References

- [CWE-601](https://cwe.mitre.org/data/definitions/601.html)
- [CWE-522](https://cwe.mitre.org/data/definitions/522.html)

## Related findings

- [CSS Injection (Reflected)](/rules/inject.css.reflected/) (`inject.css.reflected`)
- [Form Action Hijacking (Reflected)](/rules/inject.form-action.reflected/) (`inject.form-action.reflected`)
- [Link Manipulation (Reflected)](/rules/inject.link.reflected/) (`inject.link.reflected`)
- [Reflected Cross-Site Scripting](/rules/inject.xss.reflected/) (`inject.xss.reflected`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
