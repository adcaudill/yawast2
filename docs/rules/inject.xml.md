---
layout: doc
title: "XML Injection"
permalink: /rules/inject.xml/
section: reference
rule: inject.xml
description: "Input is placed in an XML document unescaped: markup in it is parsed as markup (a character reference and a CDATA section came back as text), or breaks the document (a closing tag made the parser fail)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.xml</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/91.html">CWE-91</a></p>

## What it means

Input is placed in an XML document unescaped: markup in it is parsed as markup (a character reference and a CDATA section came back as text), or breaks the document (a closing tag made the parser fail). Attackers can add or change elements (a price, a role, a recipient in a message to another system), and where the parser allows, entities and includes.

## How to fix it

Build XML with an XML library (DOM, a serializer) that escapes text, or escape &, &lt;, &gt;, and quotes in every value placed in a document.

## How yawast finds it

The [`inject.xml`](/checks/#inject.xml) check (XML, XPath, XSLT, and XInclude injection): Sends XInclude elements, XSLT instructions, XML markup, and XPath conditions in parameters, and looks for an included file, a computed product, decoded markup, XML and XPath errors, and XPath conditions that change the response. It runs at the safe level.

## References

- [CWE-91](https://cwe.mitre.org/data/definitions/91.html)

## Related findings

- [XInclude Injection](/rules/inject.xinclude/) (`inject.xinclude`)
- [XPath Injection](/rules/inject.xpath/) (`inject.xpath`)
- [XSLT Injection](/rules/inject.xslt/) (`inject.xslt`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
