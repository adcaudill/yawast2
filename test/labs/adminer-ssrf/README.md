# Adminer SSRF lab

Adminer's official images (every driver) for `apps.adminer-ssrf`: from
4.0.0 to 4.7.8, signing in with the Elasticsearch (or ClickHouse) driver
fetches `http://<server>/`, and an answer that isn't a success has its body
shown in the error (CVE-2021-21311).

| Port | Adminer | Expected |
|---|---|---|
| 10351 | 4.7.8 | `app.adminer.cve-2021-21311` (certain) |
| 10352 | 4.7.9 | nothing (the error shows the status line only) |

```sh
docker compose -f test/labs/adminer-ssrf/compose.yaml up -d
python3 test/labs/adminer-ssrf/validate.py
docker compose -f test/labs/adminer-ssrf/compose.yaml down
```

The check signs in once, without credentials, with the server set to
`example.com/yawast-missing` (a page example.com answers 404 for), carrying
the session's cookies through the redirect, and looks for example.com's
page in the error. The lab needs to reach example.com.

**Not found by the generic `inject.ssrf`:** the server field is a host name
(Adminer adds `http://` and a `/`), the answer only shows when it isn't a
success, and only after a sign-in redirect that needs Adminer's session;
the generic check sends URLs and looks at the response it's given.
