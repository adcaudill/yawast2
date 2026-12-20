# OMI lab

Microsoft's Open Management Infrastructure from its release packages
(`app/`), listening for WS-Management over HTTP on 5985 as Azure's agents
configure it, for `apps.omi` (CVE-2021-38647, OMIGOD).

| Port | OMI | Expected |
|---|---|---|
| 10881 | 1.6.8-0 | `app.omi.cve-2021-38647` |
| 10882 | 1.6.8-1 | nothing |

```sh
docker compose -f test/labs/omi/compose.yaml up -d --build
python3 test/labs/omi/validate.py
docker compose -f test/labs/omi/compose.yaml down
```

Before 1.6.8-1, OMI handles a request without an Authorization header as
root, so SCX's `ExecuteShellCommand` runs anyone's command. The check
enumerates OMI's own `OMI_Identify` class without the header: 1.6.8-0
answers with its identity (product OMI, version 1.6.8-0); 1.6.8-1 closes
the connection. No provider is called.

OMI closes the connection on a GET, so `recon.root` now falls back to a
WS-Management Identify posted to `/wsman` (anyone may send one) when the
GET fails, and takes its answer as the target's. The fixed server closes
that too, so its scan stops at `recon.root`, with nothing reported.
