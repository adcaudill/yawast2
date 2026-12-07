---
layout: doc
title: "XPath Injection"
permalink: /rules/inject.xpath/
section: reference
rule: inject.xpath
description: "Input is concatenated into an XPath query: a quote breaks it (an XPath error), or a condition added to it changes the result (count(/*)=1, true for any document, against a false count, which only XPath evaluates)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.xpath</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/643.html">CWE-643</a></p>

## What it means

Input is concatenated into an XPath query: a quote breaks it (an XPath error), or a condition added to it changes the result (count(/*)=1, true for any document, against a false count, which only XPath evaluates). Attackers can read the whole XML document the query runs on, often credentials, and bypass logins it checks.

## How to fix it

Use XPath variables (XPathVariableResolver, lxml's variables, DOMXPath with registered values) instead of concatenation, or quote values with a function that handles both quote characters (concat()).

## How yawast finds it

The [`inject.xml`](/checks/#inject.xml) check (XML, XPath, XSLT, and XInclude injection): Sends XInclude elements, XSLT instructions, XML markup, and XPath conditions in parameters, and looks for an included file, a computed product, decoded markup, XML and XPath errors, and XPath conditions that change the response. It runs at the safe level.

## References

- [CWE-643](https://cwe.mitre.org/data/definitions/643.html)

## Related findings

- [XInclude Injection](/rules/inject.xinclude/) (`inject.xinclude`)
- [XML Injection](/rules/inject.xml/) (`inject.xml`)
- [XSLT Injection](/rules/inject.xslt/) (`inject.xslt`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
