---
layout: doc
title: "Client-Side Prototype Pollution"
permalink: /rules/inject.prototype-pollution.client/
section: reference
rule: inject.prototype-pollution.client
description: "The page's own scripts take a key from the URL (such as __proto__[x] or constructor[prototype][x] in the query string or fragment) and write it into an object, which sets x on Object.prototype: every object in the page then inherits it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.prototype-pollution.client</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1321.html">CWE-1321</a></p>

## What it means

The page's own scripts take a key from the URL (such as __proto__[x] or constructor[prototype][x] in the query string or fragment) and write it into an object, which sets x on Object.prototype: every object in the page then inherits it. Confirmed in a headless browser: after the page loaded, Object.prototype had the property the URL named. Alone it does little; combined with a gadget (code that reads an unset property, such as an option or an attribute, and uses it in a sink), it becomes DOM XSS through a crafted link, and many common libraries have such gadgets.

## How to fix it

Fix the parser or merge function: skip the keys __proto__, constructor, and prototype, build objects with Object.create(null) or use a Map, and check own properties (Object.hasOwn) when walking a path. Update libraries with known prototype pollution bugs (query-string parsers, deep merges, jQuery before 3.4). Freezing Object.prototype (Object.freeze) blocks it outright where the site's code allows.

## How yawast finds it

The [`inject.prototype-pollution`](/checks/#inject.prototype-pollution) check (Client-side prototype pollution): Loads pages in headless Chrome with __proto__[x], __proto__.x, constructor[prototype][x], and constructor.prototype.x in the query string and the fragment, and reads whether the page's scripts set x on Object.prototype. It runs at the safe level.

## References

- [PortSwigger Web Security Academy - Client-side prototype pollution](https://portswigger.net/web-security/prototype-pollution/client-side)
- [CWE-1321](https://cwe.mitre.org/data/definitions/1321.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
