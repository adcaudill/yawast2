# Kibana Timelion lab

Kibana 6, each with its own Elasticsearch 6.8.6 (Elastic's image: a
256 MB heap, and no system call filter, which fails under amd64
emulation), for `apps.kibana-timelion` (CVE-2019-7609).

| Port | Kibana | Expected |
|---|---|---|
| 10937 | 6.5.4 (vulhub's image) | `app.kibana.cve-2019-7609` (firm) |
| 10938 | 6.6.1 (Elastic's image) | nothing |

```sh
docker compose -f test/labs/kibana-timelion/compose.yaml up -d
python3 test/labs/kibana-timelion/validate.py
docker compose -f test/labs/kibana-timelion/compose.yaml down
```

Before 5.6.15 and 6.6.1, Timelion's `props()` sets the path it's given
with lodash, `__proto__` included, so an expression pollutes the Kibana
process's `Object.prototype`, and the environment of the next child
process (Canvas starts one) runs the attacker's code. That proof can't be
shown without harm: any `__proto__` write lasts in the running Kibana
until it restarts, and a polluted marker shows through no API. The check
reads the version from `/api/status` (no credentials) and, for an
affected release, runs a harmless Timelion expression (`.es(*)`) to
confirm Timelion answers. Firm.
