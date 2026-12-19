# fastjson lab

vulhub's fastjson apps, which parse a JSON body posted to `/` with
fastjson, to validate the generic `inject.deserialization`:

| Port | fastjson | Expected (`--level intrusive`) |
|---|---|---|
| 10271 | 1.2.24: autoType on, `@type` names any class (CVE-2017-18349) | `inject.deserialization`, fastjson (autoType), certain |
| 10272 | 1.2.45: autoType off, but `java.lang.Class` loads a class past the checks (the 1.2.47 bypass) | `inject.deserialization`, fastjson (autoType bypass), certain |
| 10273 | 1.2.83 (both fixed) | nothing |

The app serves its JSON on GET and takes it back on POST, which nothing
it serves says: the scans give the request with `--method POST --data
'{"name":"Bob","age":25}'`, as an API's request would be given, and post
it at `--level intrusive` (it writes). The proof is a type the server
looked up by the random name the scan sent: nothing is instantiated.

```sh
docker compose -f test/labs/fastjson/compose.yaml up -d
python3 test/labs/fastjson/validate.py
docker compose -f test/labs/fastjson/compose.yaml down
```
