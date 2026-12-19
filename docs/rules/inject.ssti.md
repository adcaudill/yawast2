---
layout: doc
title: "Server-Side Template Injection"
permalink: /rules/inject.ssti/
section: reference
rule: inject.ssti
description: "A parameter is evaluated as part of a server-side template: a template expression multiplying two random numbers came back as their product."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.ssti</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1336.html">CWE-1336</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/94.html">CWE-94</a></p>

## What it means

A parameter is evaluated as part of a server-side template: a template expression multiplying two random numbers came back as their product. Template engines give access to the application's objects and often to the runtime itself, so template injection usually leads to remote code execution. The evidence names the expression syntax that worked and the engines that use it.

## Impact

Template engines give templates access to the application's objects, and usually a way from there to the runtime, so server-side template injection typically becomes remote code execution on the server.

## How it works

The application builds a template from user input (for example, rendering
`"Hello " + name` as a template) instead of passing the input to a fixed
template as data. yawast sends expressions that multiply two random numbers in
the syntax of common engines and finds their product in the response; the
finding names the syntax that worked and the engines that use it.

## How to fix it

Keep templates fixed and pass input as context:

```python
# Jinja2: vulnerable
render_template_string("Hello " + name)
# safe
render_template_string("Hello {{ name }}", name=name)
```

If users must author templates (email designers, CMS themes), use a
logic-less format (Mustache) or the engine's sandbox, and treat sandbox
escapes as a known risk: keep the engine updated.

## How yawast finds it

The [`inject.ssti`](/checks/#inject.ssti) check (Server-side template injection): Injects template expressions multiplying random numbers, in the syntaxes of the common template engines, and expression language (SpEL, OGNL, Jakarta EL, MVEL) as the whole value or in %{...}, looking for the product, the engines' parse errors, and (intrusive) a Thread.sleep delay; with --oob, each engine's lookup of an out-of-band host, for templates whose output never shows; and gives pages whose query fills their template EJS's and Pug's render options (settings[view options], pretty) set to code printing a product. It runs at the safe level.

## References

- [PortSwigger - Server-side template injection](https://portswigger.net/web-security/server-side-template-injection)
- [CWE-1336](https://cwe.mitre.org/data/definitions/1336.html)
- [CWE-94](https://cwe.mitre.org/data/definitions/94.html)

## Related findings

- [Expression Language Injection](/rules/inject.el/) (`inject.el`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
