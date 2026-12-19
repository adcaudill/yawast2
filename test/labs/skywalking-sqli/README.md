# SkyWalking GraphQL SQL injection lab

Apache SkyWalking's OAP server on H2, through its UI's `/graphql`, for the
generic `inject.sqli` (values in GraphQL arguments put in H2's SQL) and
`apps.skywalking-sqli` (CVE-2020-9483).

| Port | SkyWalking | Expected |
|---|---|---|
| 10414 | 6.5.0 | `inject.sqli` (certain) on `searchEndpoint.keyword` (CVE-2020-13921) and `queryLogs.condition.metricName`; `app.skywalking.cve-2020-9483` (certain) |
| 10413 | 7.0.0 | the same |
| 10411 | 8.3.0 | `inject.sqli` (certain) on `queryLogs.condition.metricName` (vulhub's `skywalking/8.3.0-sqli`; no CVE) |
| 10412 | 8.4.0 | nothing (`metricName` is gone from the schema) |

All are the official OAP server and UI images, `SW_STORAGE=h2`. Eight
JVMs don't fit in Docker Desktop's default memory: start two pairs at a
time (`validate.py` skips the servers that aren't up).

```sh
docker compose -f test/labs/skywalking-sqli/compose.yaml up -d oap-650 ui-650 oap-700 ui-700
python3 test/labs/skywalking-sqli/validate.py
docker compose -f test/labs/skywalking-sqli/compose.yaml down
docker compose -f test/labs/skywalking-sqli/compose.yaml up -d oap-830 ui-830 oap-840 ui-840
python3 test/labs/skywalking-sqli/validate.py
docker compose -f test/labs/skywalking-sqli/compose.yaml down
```

`http.graphql` reads the schema (introspection is on) and makes each
query field's String and ID arguments points, input objects' fields among
them: `queryLogs(condition: LogQueryCondition)` gets a request per String
field of the condition, with its required fields filled in (`state`, an
enum, its first value; `paging`, an input object, its required
`pageSize`) and the other optional ones left out (SkyWalking reads some
String fields as numbers, and a sample in each fails the whole query).

`metricName` is a table name in a FROM: the ID sample `1` is a syntax
error already, so `inject.sqli` tests from a word instead, which H2 only
can't find; a quote after it breaks the statement and two don't.

CVE-2020-9483 (6.0.0 to 6.6.0 and 7.0.0; the metrics queries' metric id)
isn't found by the generic check: its query needs a `Duration` whose
`start` and `end` are dates in SkyWalking's format, and the sample string
fails before any SQL runs. `apps.skywalking-sqli` asks `getLinearIntValues`
for `service_cpm` over a minute, with an id adding a UNION row that
computes a marker and a product: H2's conversion error names the value. In
8.x the metric condition has no id.
