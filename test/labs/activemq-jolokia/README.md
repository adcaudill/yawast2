# ActiveMQ Jolokia lab

Apache ActiveMQ's web console (credentials `admin:admin`, as it ships),
for `apps.activemq-jolokia` (CVE-2026-34197), with a self-hosted
interactsh-server answering the lab's DNS (`*.oast.example.com`) for
`--oob`.

| Port | Service | Expected (at `--level dangerous`) |
|---|---|---|
| 10899 | interactsh-server (token `lab-only-oob-token`) | |
| 10900 | ActiveMQ 6.2.2 (vulhub's image) | `app.activemq.cve-2026-34197`: firm, certain with `--oob` |
| 10901 | ActiveMQ 6.2.3 (built from `app/` as vulhub builds 6.2.2) | nothing |

```sh
docker compose -f test/labs/activemq-jolokia/compose.yaml up -d --build
python3 test/labs/activemq-jolokia/validate.py
docker compose -f test/labs/activemq-jolokia/compose.yaml down
```

Jolokia lets whoever reaches it call the Broker MBean's
`addNetworkConnector`. Given `static:(vm://x?brokerConfig=xbean:URL)`,
the broker starts an embedded broker configured from the Spring file the
URL names, which can run anything. The check changes the broker, so it
runs only at `--level dangerous`:

- it reaches Jolokia without credentials (6.0.0 to 6.1.1, CVE-2024-32114)
  or, refused, with the vendor's `admin:admin`;
- it stops if a network connector named `NC` exists already (the name the
  broker gives the one added, which it removes by that name);
- it adds a connector whose URL names the out-of-band host (with `--oob`;
  otherwise a closed port on the broker's loopback), and removes it at
  once. The file fetched isn't a Spring file, so nothing is configured.

Left in place, the connector retries the URL every few seconds; removed,
it stops (checked in the lab). 6.2.3 answers "VM scheme is not allowed".
The 6.2.3 image is built for the machine's own platform: under amd64
emulation, tar fails unpacking ActiveMQ.
