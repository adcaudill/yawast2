# Grafana snapshot lab

Grafana from its official images, each with one snapshot (`setup.sh`
makes it as admin, the image's default account), for
`apps.grafana-snapshot` (CVE-2021-39226).

| Port | Grafana | Expected |
|---|---|---|
| 10888 | 8.1.5 | `app.grafana.cve-2021-39226` |
| 10889 | 8.1.6 | nothing |

```sh
docker compose -f test/labs/grafana-snapshot/compose.yaml up -d
sh test/labs/grafana-snapshot/setup.sh
python3 test/labs/grafana-snapshot/validate.py
docker compose -f test/labs/grafana-snapshot/compose.yaml down
```

Before 7.5.11 and 8.1.6, the snapshot routes take their own placeholder
literally: `/api/snapshots/:key` answers the first snapshot without a
login, and `/api/snapshots-delete/:deleteKey` deletes it. The check asks
the first and a random key (which must answer nothing); the delete route
is never asked. Without a snapshot, both releases answer 500 to each, so
a Grafana with none shows nothing.
