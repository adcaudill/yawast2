# Generic checks on other labs (validation only)

No services of its own: `validate.py` runs the generic checks against
labs built for dedicated probes, whichever are up, each with the request
a scan would be given, and checks the finding.

| Lab | Release | Generic check | Expected |
|---|---|---|---|
| metabase-geojson | 0.40.4 (CVE-2021-41277), 9271 | `inject.path-traversal` (`api/geojson?url=`) | `file:///etc/passwd`, certain (and `inject.ssrf`) |
| spark | 3.2.1 with ACLs (CVE-2022-33891), 9801 | `inject.cmdi` at `--level intrusive` (`?doAs=`) | time-based, firm |
| wordpress-kubio | 2.5.1 (CVE-2025-2294), 10201 | `inject.path-traversal` (the classic-template parameter) | certain |
| weblogic | 10.3.6 (CVE-2017-10271), 9421 | `inject.deserialization` with `--oob` (a WorkContext holding XMLDecoder XML, as `--data`) | `InetAddress.getByName`'s lookup, firm |
| ofbiz | 17.12.01 (CVE-2020-9496), 9791 | `inject.deserialization` with `--oob` (an XML-RPC call, as `--data`) | a URLDNS object in `<serializable>`, firm |
| each lab's fixed release | | | nothing |

The deserialization check gained its two out-of-band steps for these:
an XMLDecoder document replaced with a lookup, and an XML-RPC call given a
`<serializable>` parameter (Apache XML-RPC's extension). Not found, and
left to their dedicated probes: Langflow's CVE-2025-3248 (a Python program
whose decorators run, not a value an expression lands in) and
JimuReport's CVE-2023-4450 (1.6.1 still evaluates FreeMarker, so a
generic template finding can't tell it apart).

Start the labs and let their setup finish (wordpress-kubio's setup
containers install WordPress and Kubio after the site answers). Heavy
ones (Metabase, OFBiz) fit best a batch at a time.

```sh
docker compose -f test/labs/spark/compose.yaml up -d   # and the others
python3 test/labs/generic-checks/validate.py
```

## From the root

`from_root.py` scans the same labs (and Zabbix, Cacti, phpMyAdmin,
Joomla, and Webmin) from the site's root, with no start URL and no
request given: the crawl, `recon.root`'s redirects, and
`discovery.product-endpoints` (the catalog in `internal/endpoints`) must
reach the input themselves. Let each lab finish starting (Zabbix's front
end answers before its database is ready; wordpress-kubio's setup runs
after the site answers) before running it.

```sh
python3 test/labs/generic-checks/from_root.py
```
