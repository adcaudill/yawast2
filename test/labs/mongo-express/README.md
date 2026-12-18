# mongo-express lab

mongo-express for `apps.mongo-express` (CVE-2019-10758): `/checkValid`
evaluates the document it is sent as JavaScript, outside any sandbox.

| Port | mongo-express | Expected |
|---|---|---|
| 10291 | 0.53.0 (vulhub's image; no authentication) | `app.mongo-express.cve-2019-10758` |
| 10292 | 0.54.0 (fixed, the official image; basic authentication admin / pass) | nothing |

The scans send `Authorization: Basic` for admin / pass (0.53.0 ignores
it).

A dedicated check, not the generic `inject.code`: `checkValid` answers
only Valid or Invalid, and 0.54.0 evaluates JavaScript-like documents too
(mongodb-query-parser: `(()=>({"a":1}))()` is Valid on both), so only the
escape tells them apart. The probe's documents reach `process` through
`this.constructor.constructor` and are valid only when a condition on
`process.pid` holds: Valid, then Invalid. Nothing runs.

```sh
docker compose -f test/labs/mongo-express/compose.yaml up -d
python3 test/labs/mongo-express/validate.py
docker compose -f test/labs/mongo-express/compose.yaml down
```
