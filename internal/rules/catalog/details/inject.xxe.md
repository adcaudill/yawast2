---
impact: >-
  An attacker reads files from the server, makes it send requests to internal
  services (server-side request forgery, including cloud metadata endpoints
  that hand out credentials), and can exhaust it with entity expansion.
---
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
