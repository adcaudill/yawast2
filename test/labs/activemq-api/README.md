# ActiveMQ API lab

Apache ActiveMQ Classic 6's web console, the official images, for
`apps.activemq-api` (CVE-2024-32114): before 6.1.2 the `/api` context
(Jolokia, and the message REST API) asks for no credentials by default.

| Port | ActiveMQ | Expected |
|---|---|---|
| 9251 | 6.1.1 | `app.activemq.cve-2024-32114` |
| 9252 | 6.1.2 | nothing (401) |

The official 6.1.1 image leaves the rest of the console open too (vulhub's
6.1.1 image, used for OpenWire in `test/labs/activemq`, does the same).

```sh
docker compose -f test/labs/activemq-api/compose.yaml up -d
python3 test/labs/activemq-api/validate.py
docker compose -f test/labs/activemq-api/compose.yaml down
```

The check asks `/api/jolokia/version` with the console's own `Origin`
(Jolokia refuses requests without one): Jolokia's version answer is the
proof. One GET request.
