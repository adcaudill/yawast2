# Apache Druid lab

Apache Druid 0.20.0, 0.20.1 and 0.22.0, for `apps.druid` (CVE-2021-25646,
what Metasploit's `apache_druid_js_rce` uses): before 0.20.1, a spec sent
to the indexer's sampler can turn JavaScript on itself (`"": {"enabled":
"true"}`) and have its parser's function run, and Druid's JavaScript can
call Java. And for the generic `inject.ssrf` (CVE-2021-36749): before
0.22.0 the sampler's HTTP input source reads `file:` URIs too.

| Port | Druid | Expected |
|---|---|---|
| 9771 | 0.20.0 | `app.druid.cve-2021-25646` (certain) |
| 9772 | 0.20.1 | nothing; its `/status` rules the check out before the sampler is sent anything (the sampler answers "JavaScript is disabled") |
| 9773 | 0.22.0 | nothing (`apps.druid` isn't run against it by `validate.py`) |

With `--level intrusive` and `inject.ssrf` (`validate.py` runs it on each):

| Port | Druid | Expected |
|---|---|---|
| 9771, 9772 | 0.20.0, 0.20.1 | `inject.ssrf` (certain) on the input source's URI, through `file:///etc/passwd` (CVE-2021-36749) |
| 9773 | 0.22.0 | `inject.ssrf` (certain) through `http://example.com/`: the sampler fetches and shows any http URL, as it does without authentication; no file |

Each is a coordinator that is also the overlord (which serves the sampler
and the web console), on its own ZooKeeper, with Derby for metadata and no
authentication, as Druid ships.

```sh
docker compose -f test/labs/druid/compose.yaml up -d
yawast scan http://127.0.0.1:9771/
python3 test/labs/druid/validate.py   # both at once
docker compose -f test/labs/druid/compose.yaml down
```

The check sends the sampler one inline row (no file is read, unlike the
Metasploit module's `local` firehose on `/etc`) and a function that returns
a random marker and the product of two numbers. Nothing runs on the system,
and the sampler only previews: it starts no task and stores nothing.

`validate.py` checks the findings, and from each scan's `--trace` that
0.20.1's sampler was sent nothing.

For the generic check, `discovery.product-endpoints` recognizes Druid's
console and gives the sampler's request as the console's data loader sends
it (an HTTP input source, a regex format, `numRows` 5): `inject.ssrf`
tries the URI field with the target's pages, a local file, and an outside
page. The sampler previews only: no task, nothing stored.
