---
layout: doc
title: "Expression Language Injection"
permalink: /rules/inject.el/
section: reference
rule: inject.el
description: "User input is evaluated by an expression language engine (Spring's SpEL, OGNL as Struts 2 uses it, Jakarta EL, MVEL, or JEXL): as the whole expression, or inside ${...}, #{...}, or %{...}."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.el</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/917.html">CWE-917</a></p>

## What it means

User input is evaluated by an expression language engine (Spring's SpEL, OGNL as Struts 2 uses it, Jakarta EL, MVEL, or JEXL): as the whole expression, or inside ${...}, #{...}, or %{...}. These languages can call Java methods, so attackers can usually run commands on the server. The evidence records how it was confirmed: an arithmetic expression's result, the engine's parse exception for a broken expression (and none for a well-formed one), or a harmless Thread.sleep delay.

## How to fix it

Never evaluate input as an expression: pass it as a variable to a fixed expression instead. Where an expression must come from users, use a restricted evaluation context (SpEL's SimpleEvaluationContext, OGNL's or Struts' strict member access, JEXL's restricted permissions), and keep Struts and its OGNL protections current.

## How yawast finds it

The [`inject.ssti`](/checks/#inject.ssti) check (Server-side template injection): Injects template expressions multiplying random numbers, in the syntaxes of the common template engines, and expression language (SpEL, OGNL, Jakarta EL, MVEL) as the whole value or in %{...}, looking for the product, the engines' parse errors, and (intrusive) a Thread.sleep delay; with --oob, each engine's lookup of an out-of-band host, for templates whose output never shows; and gives pages whose query fills their template EJS's and Pug's render options (settings[view options], pretty) set to code printing a product. It runs at the safe level.

## References

- [OWASP - Expression Language Injection](https://owasp.org/www-community/vulnerabilities/Expression_Language_Injection)
- [CWE-917](https://cwe.mitre.org/data/definitions/917.html)

## Related findings

- [Server-Side Template Injection](/rules/inject.ssti/) (`inject.ssti`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
