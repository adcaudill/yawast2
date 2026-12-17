# ThinkPHP lab

ThinkPHP from vulhub's images, for `apps.thinkphp`.

| Port | ThinkPHP | Expected |
|---|---|---|
| 9901 | 5.0.20 | `app.thinkphp.cve-2018-20062` (the invokefunction route) |
| 9902 | 5.0.23 | `app.thinkphp.method-override-rce` (`_method=__construct` through the captcha route) |
| 9903 | 6.0.12 | nothing |

```sh
docker compose -f test/labs/thinkphp/compose.yaml up -d
python3 test/labs/thinkphp/validate.py
docker compose -f test/labs/thinkphp/compose.yaml down
```

Both probes have PHP compute `md5()` of a random marker into the page
(through `call_user_func_array`, or the request's filters: `md5`, then
`printf`); the hash appears in no request. Nothing else runs.
