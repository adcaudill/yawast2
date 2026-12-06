---
layout: doc
title: "Client-Side Template Injection"
permalink: /rules/inject.csti/
section: reference
rule: inject.csti
description: "A parameter is reflected into a page whose AngularJS or Vue templates the browser compiles, so a template expression in it runs: yawast sent {{a*b}} and the rendered page showed the product."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.csti</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/79.html">CWE-79</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/1336.html">CWE-1336</a></p>

## What it means

A parameter is reflected into a page whose AngularJS or Vue templates the browser compiles, so a template expression in it runs: yawast sent {{a*b}} and the rendered page showed the product. HTML encoding doesn't help, because braces aren't encoded. Template expressions can run arbitrary JavaScript (AngularJS's expression sandbox, removed in 1.6, has known escapes for every version), so this is cross-site scripting: an attacker's link runs their script in the victim's session.

## How to fix it

Don't put user input inside the element the framework compiles: render it as data (a JSON value the app binds with ng-bind or v-text), or mark the region ng-non-bindable or v-pre. Server-side templates that output into a client-side app are the usual cause. Moving off AngularJS, which is no longer supported, removes the risk.

## How yawast finds it

The [`inject.csti`](/checks/#inject.csti) check (Client-side template injection): On pages that use AngularJS or Vue, sends GET parameters a template expression ({{a*b}}) and, when it's reflected raw, loads the page in a browser to see whether the framework evaluates it. It runs at the safe level.

## References

- [PortSwigger - Client-side template injection](https://portswigger.net/kb/issues/00200308_client-side-template-injection)
- [AngularJS Developer Guide - Security](https://docs.angularjs.org/guide/security)
- [CWE-79](https://cwe.mitre.org/data/definitions/79.html)
- [CWE-1336](https://cwe.mitre.org/data/definitions/1336.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
