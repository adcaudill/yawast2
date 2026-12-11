---
layout: doc
title: "Open Redirect Behind an Anti-Forgery Token"
permalink: /rules/inject.redirect.open.form/
section: reference
rule: inject.redirect.open.form
description: "A form's field sends the browser to any URL it is given, but the form carries an anti-forgery token: another site can't make a visitor's browser submit it, so a phishing link can't start the redirect."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.redirect.open.form</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/601.html">CWE-601</a></p>

## What it means

A form's field sends the browser to any URL it is given, but the form carries an anti-forgery token: another site can't make a visitor's browser submit it, so a phishing link can't start the redirect. The flaw is real (other paths to the same code may not check the token, and a token leaked or not validated opens it), but it can't be used as it stands.

## How to fix it

Redirect only to relative paths or an allowlist of hosts, compared after parsing the URL (not by string prefix); reject protocol-relative ("//host") and backslash ("/\host") forms.

## How yawast finds it

The [`inject.redirect`](/checks/#inject.redirect) check (Open redirect): Sends a URL on a marker host through redirect-like parameters and confirms a redirect to it (Location header, meta refresh, or script). It runs at the safe level.

## References

- [OWASP - Unvalidated Redirects and Forwards Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)
- [CWE-601](https://cwe.mitre.org/data/definitions/601.html)

## Related findings

- [Open Redirect](/rules/inject.redirect.open/) (`inject.redirect.open`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
