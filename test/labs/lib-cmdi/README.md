# Library command injection lab

Libraries that build a shell command from what the application passes
them, for the generic `inject.cmdi`: a small app using the library as its
documentation shows, at a vulnerable release and the fix.

| Port | App | Expected |
|---|---|---|
| 10481 | systeminformation 5.3.0 (Express): a service status page, `si.services(req.query.name)` | `inject.cmdi` (firm, time-based) on `name`, sent as an array (CVE-2021-21315) |
| 10482 | systeminformation 5.3.1 | nothing |

```sh
docker compose -f test/labs/lib-cmdi/compose.yaml up -d --build
python3 test/labs/lib-cmdi/validate.py
docker compose -f test/labs/lib-cmdi/compose.yaml down
```

systeminformation's `sanitizeShellString` walked its input by index and
dropped shell characters: given a string, it removes them; given an array
(Express's query parser makes `?name[]=x` one), each index is a whole
element, which it keeps as it is. `inject.cmdi` sends the parameter as an
array (`name[]`) when the string forms show nothing, at the intrusive
level. 5.3.1 checks the type first.

`inetLatency()` on 4.27.10 (CVE-2020-7752) was tried: plain strings were
already sanitized character by character there, and an array crashed the
process, so the CVE's way in isn't this one.
