# Apache APISIX lab

APISIX 2.11.0 (vulhub's image) for `apps.apisix` (CVE-2020-13945): the
Admin API accepts the keys APISIX's default configuration ships when
`config.yaml` sets none. One etcd, a prefix each.

| Port | Configuration | Expected |
|---|---|---|
| 9981 | `config-default.yml`: no `admin_key` (the default keys) | `app.apisix.cve-2020-13945` |
| 9982 | `config-custom.yml`: an `admin_key` of its own (the fix) | nothing ("failed to check token") |

Both allow the Admin API from any address, as vulhub's lab does.

```sh
docker compose -f test/labs/apisix/compose.yaml up -d
python3 test/labs/apisix/validate.py
docker compose -f test/labs/apisix/compose.yaml down
```

The check lists `/apisix/admin/routes` without a key (refused, by a server
naming itself APISIX) and with the default admin and viewer keys. GET
requests only. APISIX's root is a 404, so the check asks the Admin API
directly rather than waiting for a page to name APISIX.
