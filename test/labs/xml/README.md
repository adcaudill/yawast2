# XML lab

Deliberately injectable XML processing on three stacks, for validating
`inject.xml` (XPath, XML, XInclude, and XSLT injection) and `inject.xxe`.
xenon simulates XPath, XInclude, and XSLT injection (`xpath-staff`,
`xinclude-notes`, `xslt-card`) and XXE for the integration suite; this lab
is the reference.

| Stack | Port | Libraries |
|---|---|---|
| Python 3.12, Flask | 8961 | lxml 5.4 (libxml2, libxslt) |
| PHP 8.3 | 8962 | DOM, DOMXPath, XSLTProcessor (libxml2, libxslt) |
| Java 21 | 8963 | the JDK's own: DocumentBuilder (Xerces), javax.xml.xpath, XSLTC (Xalan); standard library only |

## What's tested

Each stack has `/<stack>/<case>/<mode>`, linked from `/<stack>/` (a form for
`xsltdoc`), and an OpenAPI document for the `xxe` endpoint's XML body.

| Case | What the input reaches |
|---|---|
| `xpath` | `//user[name='<input>']/email` |
| `xmlinj` | `<order><note><input></note></order>`, parsed |
| `xinclude` | the same, parsed with XInclude |
| `xslt` | an XSLT template's text: `Hello, <input>` |
| `xsltdoc` | the whole stylesheet (a form field) |
| `xxe` | the request's XML body, parsed with external entities (libxml2's `NOENT`, lxml's `resolve_entities`, the JDK's defaults) |

| Mode | On success | On an error |
|---|---|---|
| `error` | the result | the error |
| `errors` | "Saved." (the result is used, not shown) | the error |
| `generic` | the result | 500, "An error occurred" |
| `safe` | input escaped (or an XPath literal quoted safely, the application's own stylesheet, entities off) | |

## Running it

```sh
docker compose -f test/labs/xml/compose.yaml up -d --build
python3 test/labs/xml/probe.py "$(which yawast)"
docker compose -f test/labs/xml/compose.yaml down
```

`probe.py` scans each stack on its own (crawl, OpenAPI, `inject.xml`,
`inject.xxe`, `--level intrusive`), prints the matrix, and compares it with
`expected.json`. Letters: I XInclude (a file included), S XSLT (a product
computed), M XML markup parsed (a character reference and CDATA decoded), R an
XML parse error, X an XPath error, B an XPath condition, E XXE, - not found.

## Results

As of the checks' creation (yawast 0.16.0 in development):

| case | python | php | java |
|---|---|---|---|
| xpath/error | X | X | X |
| xpath/errors | X | X | X |
| xpath/generic | B | B | B |
| xpath/safe | - | - | - |
| xmlinj/error | M | M | M |
| xmlinj/errors | R | R | R |
| xmlinj/generic | M | M | M |
| xmlinj/safe | - | - | - |
| xinclude/error | I | I | I |
| xinclude/errors | R | R | R |
| xinclude/generic | I | I | I |
| xinclude/safe | - | - | - |
| xslt/error | S | S | S |
| xslt/errors | R | R | R |
| xslt/generic | S | S | S |
| xslt/safe | - | - | - |
| xsltdoc/error | S | S | ES |
| xsltdoc/errors | R | R | ER |
| xsltdoc/generic | S | S | ES |
| xsltdoc/safe | - | - | - |
| xxe/error | E | E | E |
| xxe/errors | - | E | E |
| xxe/generic | E | E | E |
| xxe/safe | - | - | - |

Every `safe` case is clean, on every stack.

- **XPath** is found by its error (each engine's: lxml's `XPathEvalError`,
  PHP's `DOMXPath::query()`, the JDK's `misquoted literal`), or, with errors
  hidden, by `count(/*)=1` against a false count, which only XPath evaluates.
- **XInclude** reads `/etc/passwd` in-band on all three.
- **XXE in a stylesheet:** the JDK's XSLT processor resolves external
  entities in the stylesheet `xsltdoc` takes as a form field, which
  `inject.xxe` tests as it tests an XML body (a parameter holding an XML
  document): `/etc/passwd` in-band, or, with errors only, the missing file
  named. lxml and PHP's XSL don't resolve them there.
- **XSLT** computes the product in a template and as a whole stylesheet; the
  evidence names the processor (libxslt, Xalan XSLTC).
- **XML injection** is found by markup the parser decoded, or by a parse
  error where a comment, well-formed anywhere, isn't one.
- **XXE** reads `/etc/passwd` in-band on all three. With the content not
  shown, PHP and the JDK are found by the error naming a missing file the
  entity pointed to.
- **What's left**: blind XXE on lxml, which loads nothing for a missing file
  and says nothing; that needs an out-of-band channel.
