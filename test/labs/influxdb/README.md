# InfluxDB lab

InfluxDB 1.x with authentication on, for `apps.influxdb`
(CVE-2019-20933): with no shared secret configured, a JWT signed with an
empty secret is accepted.

| Port | InfluxDB | Expected |
|---|---|---|
| 9291 | 1.6.6 (vulhub's image) | `app.influxdb.cve-2019-20933` |
| 9292 | 1.7.6 (the official image) | nothing: its version (`X-Influxdb-Version`) rules the probe out ("bearer auth disabled") |

```sh
docker compose -f test/labs/influxdb/compose.yaml up -d
python3 test/labs/influxdb/validate.py
docker compose -f test/labs/influxdb/compose.yaml down
```

The check reads `/ping`, confirms `/query?q=SHOW DATABASES` is refused
anonymously, then sends it with an HS256 JWT naming `admin` (and `root`)
signed with an empty secret. Read only.
