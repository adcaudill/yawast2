---
layout: doc
title: "Reflected Cross-Site Scripting"
permalink: /rules/inject.xss.reflected/
section: reference
rule: inject.xss.reflected
description: "A request parameter is reflected into the page without encoding suitable for its context, allowing an attacker to inject markup or script that runs in a victim's browser when they follow a crafted link."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.xss.reflected</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/79.html">CWE-79</a></p>

## What it means

A request parameter is reflected into the page without encoding suitable for its context, allowing an attacker to inject markup or script that runs in a victim's browser when they follow a crafted link. The evidence records the context (HTML, attribute, script, ...) and the injected markup that was confirmed in the response. A parameter of PATH_INFO is text added after a script's path, which pages write back as their own address (PHP_SELF).

## Impact

An attacker who gets a user to open a crafted link runs their own script in that user's session on your site: they can read what the user sees, act as the user (change their email or password, make purchases), and steal tokens that scripts can reach.

## How it works

The page writes the parameter's value into its HTML without encoding it for
where it lands, so markup or script in the value becomes part of the page.
yawast reports the context it confirmed (`html`, `attribute`, `raw-text` for
a script block, and so on) with a payload that breaks out of it.

## How to fix it

Encode output for its context, which templating engines do by default:
React, Vue, and Angular escape interpolated values, as do Jinja2, Django,
ERB, and Razor. The bugs come from bypassing that:

- `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]`, `{% autoescape off %}`, `|safe`, `html_safe`, `@Html.Raw`;
- values written into `<script>` blocks or event-handler attributes, where HTML encoding is not enough: serialize data as JSON into a `data-` attribute or a `<script type="application/json">` block instead;
- user-supplied URLs in `href` or `src`: allow only `http:` and `https:` schemes.

A Content-Security-Policy without `'unsafe-inline'` (with nonces or hashes)
stops most injected scripts from running, as a second layer.

## How yawast finds it

The [`inject.xss`](/checks/#inject.xss) check (Reflected cross-site scripting): Reflects a marker through each parameter, determines the HTML context, and confirms that context-appropriate markup is reflected without encoding; where script can't be injected, confirms control of CSS, a link, a form's action, or the base URL. It runs at the safe level.

## References

- [OWASP - Cross Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [CWE-79](https://cwe.mitre.org/data/definitions/79.html)

## Related findings

- [CSS Injection (Reflected)](/rules/inject.css.reflected/) (`inject.css.reflected`)
- [Form Action Hijacking of a Password Form (Reflected)](/rules/inject.form-action.credentials/) (`inject.form-action.credentials`)
- [Form Action Hijacking (Reflected)](/rules/inject.form-action.reflected/) (`inject.form-action.reflected`)
- [Link Manipulation (Reflected)](/rules/inject.link.reflected/) (`inject.link.reflected`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
