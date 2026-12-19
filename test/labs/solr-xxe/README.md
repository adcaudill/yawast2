# Solr XXE lab

Apache Solr for the generic `inject.xxe` (CVE-2017-12629): before 7.1.0
the XML query parser (`defType=xmlparser`) resolves external entities in
`q`.

| Port | Solr | Expected |
|---|---|---|
| 10381 | 7.0.1 (the official image, a `demo` core) | `inject.xxe` (certain) on `q` |
| 10382 | 7.1.0 (the official image, a `demo` core) | nothing |
| 10380 | interactsh-server (`*.oast.lab`), for `--oob` | |

```sh
docker compose -f test/labs/solr-xxe/compose.yaml up -d
python3 test/labs/solr-xxe/validate.py
docker compose -f test/labs/solr-xxe/compose.yaml down
```

The scan starts at the core's select with the XML query parser
(`/solr/demo/select?defType=xmlparser&q=<TermQuery .../>`): nothing links
to it, and the core's name is the site's. `inject.xxe` takes a parameter
whose value is an XML document as it takes an XML body: the document gets
a DOCTYPE and an entity. Solr doesn't show the entity's text, but 7.0.1's
error names the missing file a random entity pointed to (error-based, no
`--oob` needed); 7.1.0 answers "External Entity resolving unsupported".
With `--oob`, 7.0.1 also fetches the out-of-band host.
