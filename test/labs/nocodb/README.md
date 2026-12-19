# NocoDB lab

NocoDB with its own SQLite, for the generic `http.static-traversal`.

| Port | NocoDB | Expected |
|---|---|---|
| 10621 | 0.106.0 (CVE-2023-35843) | `http.static-traversal` (certain), `plain`: `/download/../../(...)/etc/passwd` |
| 10622 | 0.111.0 | nothing (404) |

```sh
docker compose -f test/labs/nocodb/compose.yaml up -d
python3 test/labs/nocodb/validate.py
docker compose -f test/labs/nocodb/compose.yaml down
```

NocoDB's `/download/<path>` serves attachments by their path, which
climbed out with `../` (or `..%2f`) before 0.111.0 (0.109.2 still did;
the advisory says through 0.106.0, or 0.109.1). Nothing links to the
route, so the product endpoint catalog names it as a directory of
NocoDB's (recognized by its dashboard's `nocodb-sdk` script, or
`/api/v1/version`), and `http.static-traversal` climbs out of it.
