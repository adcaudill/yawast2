# Apache Unomi lab

Apache's Unomi images on one Elasticsearch (an index prefix each), for
`apps.unomi` (CVE-2020-13942).

| Port | Unomi | Expected |
|---|---|---|
| 10724 | 1.5.1 | `app.unomi.cve-2020-13942` (firm) |
| 10725 | 1.5.4 (fixed; Apache published no 1.5.2 or 1.5.3 image) | nothing |

```sh
docker compose -f test/labs/unomi/compose.yaml up -d   # Unomi takes a minute or two to start
python3 test/labs/unomi/validate.py
docker compose -f test/labs/unomi/compose.yaml down
```

`/context.json` is the endpoint the tracked sites' pages call, open to
anyone. Before 1.5.2, a condition in its `filters` whose parameter is
written `script::...` was run as MVEL. The check sends
`script::Thread.sleep(n)` (MVEL imports `java.lang`; the fully qualified
`java.lang.Thread` isn't resolved) and confirms the delay with a control
and the delay doubled. Unomi answers `200` either way, with nothing of the
expression in it. Every request carries the first answer's profile
(`context-profile-id`) and session, so the scan leaves one visitor's
records. Unomi serves no pages, so nothing in a crawl leads a generic
check to it.
