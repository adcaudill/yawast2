# Solr replication lab

Apache Solr's official images with a core (`demo`), for
`apps.solr-replication`.

| Port | Solr | Expected |
|---|---|---|
| 10710 | 8.8.1 (CVE-2021-27905) | `app.solr.cve-2021-27905` (certain) |
| 10711 | 8.8.2 | nothing |

```sh
docker compose -f test/labs/solr-replication/compose.yaml up -d
python3 test/labs/solr-replication/validate.py
docker compose -f test/labs/solr-replication/compose.yaml down
```

Before 8.8.2 a core's replication handler fetched its index from whatever
`masterUrl` it was given. The fetch runs in the background and the request
is answered "OK" on both releases, so the check reads the handler's
`details` a few seconds later: 8.8.1 names the made-up leader (a `.invalid`
host, which resolves nowhere) with a failed fetch; 8.8.2 refuses the URL
before trying (it isn't in `shardsWhitelist`) and records nothing. The core
list (`/solr/admin/cores`) names the core. The generic `inject.ssrf` can't
see it: the answer is the same either way, and only an out-of-band lookup
would show the fetch.
