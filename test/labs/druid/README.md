# Apache Druid lab

Apache Druid 0.20.0 and 0.20.1, for `apps.druid` (CVE-2021-25646, what
Metasploit's `apache_druid_js_rce` uses): before 0.20.1, a spec sent to the
indexer's sampler can turn JavaScript on itself (`"": {"enabled": "true"}`)
and have its parser's function run, and Druid's JavaScript can call Java.

| Port | Druid | Expected |
|---|---|---|
| 9771 | 0.20.0 | `app.druid.cve-2021-25646` (certain) |
| 9772 | 0.20.1 | nothing; its `/status` rules the check out before the sampler is sent anything (the sampler answers "JavaScript is disabled") |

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
