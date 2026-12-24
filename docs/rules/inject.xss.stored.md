---
layout: doc
title: "Stored Cross-Site Scripting"
permalink: /rules/inject.xss.stored/
section: reference
rule: inject.xss.stored
description: "Input the application stores (a comment, a profile field, a message) is shown later on a page without encoding suitable for where it lands, so markup or script an attacker submits once runs in the browser of every visitor who opens that page, with no link to follow: their sessions, their actions in the application, and what the page shows them are the attacker's."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.xss.stored</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/79.html">CWE-79</a></p>

## What it means

Input the application stores (a comment, a profile field, a message) is shown later on a page without encoding suitable for where it lands, so markup or script an attacker submits once runs in the browser of every visitor who opens that page, with no link to follow: their sessions, their actions in the application, and what the page shows them are the attacker's. The evidence names the page it's shown on (shown_at), who sees it (seen_by: anyone, when the page shows it without the scan's session; or another account, where only it is shown the value, such as an administrator reading what a customer sent), whether the page's own script draws it (drawn_by), the context, and what each special character becomes there. yawast confirmed it with markup that does nothing (an element or attribute of its own, a script string joined to another); test content it submitted stays on the site, listed in the check's notes.

## How to fix it

Encode stored data for the context it's written into, every time it's written (HTML body, attribute, JavaScript, URL), with a templating system that does this by default; where users may submit formatting, allow it through a vetted HTML sanitizer (an allowlist of elements and attributes), not a filter of known-bad ones. A restrictive Content-Security-Policy limits what injected markup can run.

## How yawast finds it

The [`inject.xss.stored`](/checks/#inject.xss.stored) check (Stored cross-site scripting): Submits a character-survival probe through each field of each form, query, and JSON body, fetches the site's pages again, as each of the scan's accounts and as the browser draws them, to find where each is shown and what its filtering lets through, then confirms with inert markup that leaves the page working (and, where it shows as text, a Markdown and a BBCode link to a javascript: URL); whether anyone sees it is checked without the scan's session. Where a CSV export shows a stored value, a formula (=marker) is stored, and reported when the export writes it as it is. It runs at the intrusive level.

The [`inject.stored-later`](/checks/#inject.stored-later) check (Stored values shown later): Fetches the site's pages once more at the end of the scan, as each of the scan's accounts, for stored cross-site scripting and second-order SQL injection that show only some time after the value was stored. It runs at the intrusive level.

## References

- [OWASP - Cross Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [CWE-79](https://cwe.mitre.org/data/definitions/79.html)

## Related findings

- [CSV (Formula) Injection](/rules/inject.csv/) (`inject.csv`)
- [SQL Injection (Second-Order)](/rules/inject.sqli.second-order/) (`inject.sqli.second-order`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
