---
layout: doc
title: "XSLT Injection"
permalink: /rules/inject.xslt/
section: reference
rule: inject.xslt
description: "Input becomes part of an XSLT stylesheet the server runs (inserted into one, or taken as the whole stylesheet): an xsl:value-of computing a product came back computed."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.xslt</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/91.html">CWE-91</a></p>

## What it means

Input becomes part of an XSLT stylesheet the server runs (inserted into one, or taken as the whole stylesheet): an xsl:value-of computing a product came back computed. Depending on the processor, XSLT can read files (document()), make requests, and, with extension functions (Java in Xalan and Saxon, PHP's registerPHPFunctions), run code.

## How to fix it

Never build stylesheets from input or accept them from users; pass input as a stylesheet parameter instead. Turn off extension functions and secure processing features the application doesn't need.

## How yawast finds it

The [`inject.xml`](/checks/#inject.xml) check (XML, XPath, XSLT, and XInclude injection): Sends XInclude elements, XSLT instructions, XML markup, and XPath conditions in parameters, and looks for an included file, a computed product, decoded markup, XML and XPath errors, and XPath conditions that change the response. It runs at the safe level.

## References

- [CWE-91](https://cwe.mitre.org/data/definitions/91.html)

## Related findings

- [XInclude Injection](/rules/inject.xinclude/) (`inject.xinclude`)
- [XML Injection](/rules/inject.xml/) (`inject.xml`)
- [XPath Injection](/rules/inject.xpath/) (`inject.xpath`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
