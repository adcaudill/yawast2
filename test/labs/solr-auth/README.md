# Solr authentication lab

Apache Solr in cloud mode with basic authentication, for `apps.solr-pki`
(CVE-2024-45216): a request with a PKI header (`SolrAuthV2`, meant for
Solr's own nodes) whose path ends in `/admin/info/key` skips
authentication, and Solr serves the path before a `:` in it.

| Port | Solr | Expected |
|---|---|---|
| 10171 | 9.6.1 | `app.solr.cve-2024-45216` |
| 10172 | 9.7.0 (fixed) | nothing (401) |

Each runs with its embedded ZooKeeper; `security.json`, copied into it
once it's up, is Solr's documented basic-auth example (`solr` /
`SolrRocks`, `blockUnknown`), whose only permission is `security-edit`.
The bypass skips authentication, not authorization: what a role guards
stays guarded, and an `all` permission closes it.

```sh
docker compose -f test/labs/solr-auth/compose.yaml up -d
python3 test/labs/solr-auth/validate.py
docker compose -f test/labs/solr-auth/compose.yaml down
```

The probe lists collections (none here): a GET.
