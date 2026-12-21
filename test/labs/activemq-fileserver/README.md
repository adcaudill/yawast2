# ActiveMQ fileserver lab

Apache ActiveMQ's web console from vulhub's images (MIT), for
`apps.activemq-fileserver` (CVE-2016-3088).

| Port | ActiveMQ | Expected (at `--level intrusive`) |
|---|---|---|
| 10886 | 5.11.1 | `app.activemq.cve-2016-3088` |
| 10887 | 5.17.3 | nothing |

```sh
docker compose -f test/labs/activemq-fileserver/compose.yaml up -d
python3 test/labs/activemq-fileserver/validate.py
docker compose -f test/labs/activemq-fileserver/compose.yaml down
```

Before 5.14.0, the console's `/fileserver/` stores whatever anyone PUTs,
and its MOVE takes the file anywhere on disk (a JSP into the web root, a
cron file). The check PUTs a text file holding a random marker, reads it
back, and deletes it; nothing is moved. 5.17.3 asks for credentials
everywhere (and with them, `/fileserver/` is gone: 404).
