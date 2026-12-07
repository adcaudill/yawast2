---
layout: doc
title: "XInclude Injection"
permalink: /rules/inject.xinclude/
section: reference
rule: inject.xinclude
description: "Input is placed in an XML document the server parses with XInclude processing, so an xi:include element in it pulls another document into the response: here, a system file read from the server's disk."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.xinclude</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/91.html">CWE-91</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/611.html">CWE-611</a></p>

## What it means

Input is placed in an XML document the server parses with XInclude processing, so an xi:include element in it pulls another document into the response: here, a system file read from the server's disk. Attackers can read any file the application can.

## How to fix it

Escape input before placing it in XML (or build documents with an XML library, never by concatenation), and turn XInclude processing off unless it's needed (setXIncludeAware(false), no xinclude() calls).

## How yawast finds it

The [`inject.xml`](/checks/#inject.xml) check (XML, XPath, XSLT, and XInclude injection): Sends XInclude elements, XSLT instructions, XML markup, and XPath conditions in parameters, and looks for an included file, a computed product, decoded markup, XML and XPath errors, and XPath conditions that change the response. It runs at the safe level.

## References

- [CWE-91](https://cwe.mitre.org/data/definitions/91.html)
- [CWE-611](https://cwe.mitre.org/data/definitions/611.html)

## Related findings

- [XML Injection](/rules/inject.xml/) (`inject.xml`)
- [XPath Injection](/rules/inject.xpath/) (`inject.xpath`)
- [XSLT Injection](/rules/inject.xslt/) (`inject.xslt`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
