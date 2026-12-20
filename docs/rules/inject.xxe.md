---
layout: doc
title: "XML External Entity Injection"
permalink: /rules/inject.xxe/
section: reference
rule: inject.xxe
description: "The server parses XML with external entities enabled: a DOCTYPE declaring an entity that reads a system file (/etc/passwd or win.ini) came back with the file's content."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.xxe</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/611.html">CWE-611</a></p>

## What it means

The server parses XML with external entities enabled: a DOCTYPE declaring an entity that reads a system file (/etc/passwd or win.ini) came back with the file's content. An attacker can read files the application can, reach internal services (server-side request forgery), and often exhaust the server. A technique of content-type-switch means an endpoint that takes JSON also parses XML; xml-parameter, that a parameter holding an XML document is parsed (Solr's XML query parser, CVE-2017-12629).

## Impact

An attacker reads files from the server, makes it send requests to internal services (server-side request forgery, including cloud metadata endpoints that hand out credentials), and can exhaust it with entity expansion.

## How it works

The application parses XML with external entities enabled: a document can
declare an entity that the parser fills from a file or URL. yawast sends a
document whose entity reads `/etc/passwd` or `win.ini` and finds the file in
the response. A `technique` of `content-type-switch` means an endpoint that
expects JSON also accepted XML.

## How to fix it

Turn off DTDs (or at least external entities) in the parser:

```java
DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
```

```python
# Python: use defusedxml instead of xml.etree / lxml for untrusted input
from defusedxml.ElementTree import fromstring
```

In .NET, `XmlReaderSettings.DtdProcessing = DtdProcessing.Prohibit` (the
default since .NET 4.5.2 for `XmlReader`). Endpoints that only need JSON
should reject other content types.

## How yawast finds it

The [`inject.xxe`](/checks/#inject.xxe) check (XML external entities): Sends XML bodies (JSON bodies converted to XML, and parameters that hold XML documents) with an external entity that reads a system file, and XML bodies as MTOM with an XOP include of it, and reports requests whose responses contain the file (or, with --oob, whose parser fetches the entity). It runs at the safe level.

## References

- [OWASP XML External Entity Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)
- [CWE-611](https://cwe.mitre.org/data/definitions/611.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
