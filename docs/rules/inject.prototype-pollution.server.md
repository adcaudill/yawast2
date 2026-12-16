---
layout: doc
title: "Server-Side Prototype Pollution"
permalink: /rules/inject.prototype-pollution.server/
section: reference
rule: inject.prototype-pollution.server
description: "The application merged a \"__proto__\" member of a JSON request body into Object.prototype, in its own process."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.prototype-pollution.server</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1321.html">CWE-1321</a></p>

## What it means

The application merged a "__proto__" member of a JSON request body into Object.prototype, in its own process. After a body whose "__proto__" set exposedHeaders to a header name of yawast's own, and "json spaces" to 7, its pages named that header in Access-Control-Expose-Headers (as the cors middleware does with an option it finds on Object.prototype), or its JSON, compact before, came back indented by seven spaces (as Express up to 4.17 does with that setting). Every object in the process now inherits whatever a request puts there: properties the code reads when unset can grant access (isAdmin, a role), change the options of a call that runs a program (shell, env, NODE_OPTIONS: code execution), or stop the application. The change lasts until the process restarts; yawast set both properties back (exposedHeaders null, "json spaces" 0) after the test.

## How to fix it

Fix the merge, clone, or set-by-path function that copies request bodies into objects: skip the keys __proto__, constructor, and prototype, or use a library version that does (lodash.merge before 4.17.17 and many deep-merge packages had this bug). Build objects from input with Object.create(null), or use a Map; validate bodies against a schema that rejects unknown keys; and consider starting Node.js with --disable-proto=delete, or freezing Object.prototype. Restart the application to clear what the test (or anyone) set.

## How yawast finds it

The [`inject.prototype-pollution-server`](/checks/#inject.prototype-pollution-server) check (Server-side prototype pollution): At --level dangerous, for test systems: adds "__proto__" with a header name of yawast's own as exposedHeaders, and "json spaces": 7, to requests with JSON bodies, and reports pages that then name the header in Access-Control-Expose-Headers (the cors middleware) or come back indented by seven spaces (Express up to 4.17); sets both back after. It runs at the  level.

## References

- [PortSwigger Research - Server-side prototype pollution, black-box detection without the DoS](https://portswigger.net/research/server-side-prototype-pollution)
- [PortSwigger - Server-side prototype pollution](https://portswigger.net/web-security/prototype-pollution/server-side)
- [CWE-1321](https://cwe.mitre.org/data/definitions/1321.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
