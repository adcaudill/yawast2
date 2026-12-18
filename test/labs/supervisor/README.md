# Supervisor lab

Supervisor's web interface (no username, as by default) for
`apps.supervisor` (CVE-2017-11610): XML-RPC method names are resolved
attribute by attribute, into the modules Supervisor imports.

| Port | Supervisor | Expected |
|---|---|---|
| 9331 | 3.3.2 (vulhub's image) | `app.supervisor.cve-2017-11610` |
| 9332 | 3.3.3 (built from `app/`, vulhub's recipe) | nothing (`UNKNOWN_METHOD`) |

```sh
docker compose -f test/labs/supervisor/compose.yaml up -d --build
python3 test/labs/supervisor/validate.py
docker compose -f test/labs/supervisor/compose.yaml down
```

The check calls
`supervisor.supervisord.options.warnings.linecache.os.path.basename` with
`/tmp/<marker>`: the marker returned means any function, `os.system`
included, can be called. `basename` does nothing else.
