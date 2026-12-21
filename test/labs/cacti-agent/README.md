# Cacti remote agent lab

Cacti for `apps.cacti-remote-agent` (CVE-2022-46169).

| Port | Cacti | Expected |
|---|---|---|
| 10720 | 1.2.22 (vulhub's image) | `app.cacti.cve-2022-46169` (firm) |
| 10721 | 1.2.23 (the cacti-sqli lab's build of vulhub's recipe) | nothing |

```sh
docker compose -f test/labs/cacti-agent/compose.yaml up -d --build
python3 test/labs/cacti-agent/validate.py
docker compose -f test/labs/cacti-agent/compose.yaml down
```

Each Cacti has its own MySQL; the cacti-sqli lab's `entrypoint.sh` loads
the schema and marks the install done (vulhub's 1.2.22 image also needs
its `log/` given to the web server).

`remote_agent.php` takes `X-Forwarded-For` as the caller's address, so
`127.0.0.1` passes as the local poller, and its `polldata` action put
`poller_id` into a shell command unescaped. 1.2.23 escapes `poller_id` but
still trusts the header (`proxy_headers` defaults to on in 1.2.x): both
releases refuse the poll-data request without the header and answer it
(`[]`) with it. So the check reads the release from
`include/cacti_version` and reports the bypass only before 1.2.23. The
request names a data source that doesn't exist, so nothing runs; showing
the command injection itself would take a script-server data source on
the target, which a fresh install doesn't have.
