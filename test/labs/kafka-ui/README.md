# kafka-ui lab

Provectus kafka-ui (no authentication, as it ships) over one Kafka broker
(Apache's image, KRaft) whose topic `orders` holds a message (`seed`
writes it), for `apps.kafka-ui`.

| Port | kafka-ui | Expected |
|---|---|---|
| 10748 | 0.7.1 | `app.kafka-ui.cve-2023-52251` (certain) |
| 10749 | 0.7.2 | nothing |

```sh
docker compose -f test/labs/kafka-ui/compose.yaml up -d
python3 test/labs/kafka-ui/validate.py
docker compose -f test/labs/kafka-ui/compose.yaml down
```

The message search (`/api/clusters/<cluster>/topics/<topic>/messages`)
takes a Groovy script as its filter (`filterQueryType=GROOVY_SCRIPT`).
The check lists the clusters and their topics, then searches a topic with
data using `a * b == <product>` and `a * b == <product + 1>`, numbers of
its own: 0.7.1 returns the message for the first and nothing for the
second; 0.7.2 runs no Groovy filters (nothing either way). It needs a
topic with a message, which a cluster in use has; a filter that only
multiplies is the whole of what runs.
