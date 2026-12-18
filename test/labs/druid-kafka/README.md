# Druid Kafka lab

Apache Druid with its Kafka extension, for `apps.druid-kafka-jndi`
(CVE-2023-25194): the indexer's sampler, open without credentials, builds
a Kafka consumer from the properties it is sent, and kafka-clients before
3.4 runs the JAAS module `sasl.jaas.config` names, `JndiLoginModule`
included: a JNDI lookup of its provider URL.

| Port | Service | Expected (with `--oob`) |
|---|---|---|
| 10220 | interactsh-server (`*.oast.example.com`, token `lab-only-oob-token`) | |
| 10221 | Druid 25.0.0 (kafka-clients 3.3) | `app.druid.cve-2023-25194`, certain |
| 10222 | Druid 26.0.0 (kafka-clients 3.4: "JndiLoginModule is not allowed") | nothing |

Each is a coordinator that is also the overlord, on ZooKeeper and Derby
(as `test/labs/druid`), with `druid-kafka-indexing-service` loaded, and
uses the interactsh-server for DNS. Without `--oob` the check doesn't run.

```sh
docker compose -f test/labs/druid-kafka/compose.yaml up -d
python3 test/labs/druid-kafka/validate.py
docker compose -f test/labs/druid-kafka/compose.yaml down
```

The Kafka broker named is `127.0.0.1:1`, the out-of-band server answers
nothing a JNDI client loads, and the sampler stores nothing.
