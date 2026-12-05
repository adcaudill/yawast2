---
layout: doc
title: "DOM-Based Open Redirect"
permalink: /rules/inject.redirect.dom/
section: reference
rule: inject.redirect.dom
description: "The page's JavaScript navigates to a URL taken from the page's own URL (fragment or query), so a crafted link sends the victim anywhere, including javascript: URLs that run script."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.redirect.dom</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/601.html">CWE-601</a></p>

## What it means

The page's JavaScript navigates to a URL taken from the page's own URL (fragment or query), so a crafted link sends the victim anywhere, including javascript: URLs that run script. Confirmed in a headless browser, which attempted to navigate to the marker host.

## How to fix it

Navigate only to relative paths or allowlisted hosts, after parsing the URL; never to javascript URLs.

## How yawast finds it

The [`inject.dom.browser`](/checks/#inject.dom.browser) check (DOM-based XSS and open redirect (headless browser)): Loads pages in headless Chrome with payloads in the fragment and query, and confirms execution, markup reaching a sink, or navigation to a marker host. It runs at the safe level, off by default (run it with `--enable inject.dom.browser`).

## References

- [CWE-601](https://cwe.mitre.org/data/definitions/601.html)

## Related findings

- [DOM-Based Cross-Site Scripting](/rules/inject.xss.dom/) (`inject.xss.dom`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
