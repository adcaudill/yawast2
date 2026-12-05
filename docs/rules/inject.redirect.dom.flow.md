---
layout: doc
title: "Possible DOM-Based Open Redirect (Source to Navigation in JavaScript)"
permalink: /rules/inject.redirect.dom.flow/
section: reference
rule: inject.redirect.dom.flow
description: "Static analysis of the page's JavaScript found data from the URL flowing to a navigation (location, location.assign, window.open) without validation."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.redirect.dom.flow</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/601.html">CWE-601</a></p>

## What it means

Static analysis of the page's JavaScript found data from the URL flowing to a navigation (location, location.assign, window.open) without validation. This is a lead, not a confirmation.

## How to fix it

Review the flow; navigate only to relative paths or allowlisted hosts.

## How yawast finds it

The [`inject.dom.static`](/checks/#inject.dom.static) check (DOM-based XSS and open redirect (static analysis)): Tracks URL-derived values (location.hash, location.search, document.referrer, ...) through the site's JavaScript to sinks such as innerHTML, document.write, eval, and location. It runs at the passive level.

## References

- [CWE-601](https://cwe.mitre.org/data/definitions/601.html)

## Related findings

- [Possible DOM-Based XSS (Source to Sink in JavaScript)](/rules/inject.xss.dom.flow/) (`inject.xss.dom.flow`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
