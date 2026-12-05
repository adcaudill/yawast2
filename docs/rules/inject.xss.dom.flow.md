---
layout: doc
title: "Possible DOM-Based XSS (Source to Sink in JavaScript)"
permalink: /rules/inject.xss.dom.flow/
section: reference
rule: inject.xss.dom.flow
description: "Static analysis of the page's JavaScript found data from the URL (such as location.hash or location.search) flowing to a dangerous sink (innerHTML, document.write, eval, jQuery's html(), ...) with no encoding on the way."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.xss.dom.flow</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/79.html">CWE-79</a></p>

## What it means

Static analysis of the page's JavaScript found data from the URL (such as location.hash or location.search) flowing to a dangerous sink (innerHTML, document.write, eval, jQuery's html(), ...) with no encoding on the way. This is a lead, not a confirmation: the code may not run, or may validate the value in ways the analysis does not see. The headless browser check (--enable inject.dom.browser) confirms such flows.

## How to fix it

Review the flow; write untrusted data with safe APIs (textContent, createElement) or sanitize it (DOMPurify) before an HTML sink.

## How yawast finds it

The [`inject.dom.static`](/checks/#inject.dom.static) check (DOM-based XSS and open redirect (static analysis)): Tracks URL-derived values (location.hash, location.search, document.referrer, ...) through the site's JavaScript to sinks such as innerHTML, document.write, eval, and location. It runs at the passive level.

## References

- [OWASP - DOM based XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [CWE-79](https://cwe.mitre.org/data/definitions/79.html)

## Related findings

- [Possible DOM-Based Open Redirect (Source to Navigation in JavaScript)](/rules/inject.redirect.dom.flow/) (`inject.redirect.dom.flow`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
