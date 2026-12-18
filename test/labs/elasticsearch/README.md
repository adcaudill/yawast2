# Elasticsearch lab

Elasticsearch 1.x from vulhub's images, for
`apps.elasticsearch-scripting`.

| Port | Elasticsearch | Expected |
|---|---|---|
| 9971 | 1.1.1 | `app.elasticsearch.cve-2014-3120`: an MVEL script field computes a product (dynamic scripting on by default) |
| 9972 | 1.4.2 | `app.elasticsearch.cve-2015-1427`: a Groovy script field reaches `java.util.Locale` by reflection, past the sandbox |
| 9973 | 1.6.0 | nothing |

Each node is its own cluster with multicast discovery off (1.x nodes find
each other on the network otherwise, and the probes then run across
versions). Script fields run on search hits, so `validate.py` indexes one
document in each first.

```sh
docker compose -f test/labs/elasticsearch/compose.yaml up -d
python3 test/labs/elasticsearch/validate.py
docker compose -f test/labs/elasticsearch/compose.yaml down
```

The Groovy sandbox lets arithmetic through on fixed releases too, so the
check uses reflection (Class.forName, then Locale.getDefault()), which
only an escape allows. It searches only; nothing changes.
