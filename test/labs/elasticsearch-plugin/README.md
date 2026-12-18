# Elasticsearch site plugin lab

Elasticsearch 1.x with the head site plugin, for
`apps.elasticsearch-plugin` (CVE-2015-3337): site plugins' files are
served from a path that `../` climbs out of.

| Port | Elasticsearch | Expected |
|---|---|---|
| 10061 | 1.4.4 + head | `app.elasticsearch.cve-2015-3337` |
| 10062 | 1.6.0 + head | nothing; its version rules the probe out |

Both are vulhub's images with `plugin -install mobz/elasticsearch-head`
(the `Dockerfile`, as vulhub's lab), each its own cluster with multicast
off.

```sh
docker compose -f test/labs/elasticsearch-plugin/compose.yaml up -d --build
python3 test/labs/elasticsearch-plugin/validate.py
docker compose -f test/labs/elasticsearch-plugin/compose.yaml down
```

The check lists the site plugins (`/_nodes/plugins`) and asks each for
`/_plugin/<name>/../…/etc/passwd`, sent as written.
