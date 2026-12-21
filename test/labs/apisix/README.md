# Apache APISIX lab

APISIX 2.11.0 (vulhub's image) for `apps.apisix` (CVE-2020-13945): the
Admin API accepts the keys APISIX's default configuration ships when
`config.yaml` sets none. One etcd, a prefix each.

| Port | Configuration | Expected |
|---|---|---|
| 9981 | `config-default.yml`: no `admin_key` (the default keys) | `app.apisix.cve-2020-13945` |
| 9982 | `config-custom.yml`: an `admin_key` of its own (the fix) | nothing ("failed to check token") |

| 10722 | 2.12.0 (Apache's image), `config-local.yml`: the Admin API for 127.0.0.0/24 only, as shipped, default keys | `app.apisix.cve-2022-24112` |
| 10723 | 2.12.1, the same | nothing (`batch-requests` isn't served: 404) |

The first two allow the Admin API from any address, as vulhub's lab
does.

```sh
docker compose -f test/labs/apisix/compose.yaml up -d
python3 test/labs/apisix/validate.py
docker compose -f test/labs/apisix/compose.yaml down
```

The check lists `/apisix/admin/routes` without a key (refused, by a server
naming itself APISIX) and with the default admin and viewer keys. GET
requests only. APISIX's root is a 404, so the check asks the Admin API
directly rather than waiting for a page to name APISIX.

## CVE-2022-24112

Where the Admin API refuses the address (a 403 from OpenResty), the check
asks `batch-requests` for the routes list with the default admin key:
refused without `X-Real-IP`, listed with `X-Real-IP: 127.0.0.1` (the
plugin makes the request from 127.0.0.1, which APISIX trusts for the
header). The plugin adds its own `X-Real-IP` (the caller's) under the
configured name beside the lower-cased one given, and which goes first
changes with the worker and the other headers: by hand about half pass,
from the scan fewer. The check tries up to 20 times, on a connection each,
with a different number of headers of no meaning each time; in the lab it
found the flaw in every one of eight scans. The batch is a POST; the
request it carries is a GET.
