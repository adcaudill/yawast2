# nginx range lab

nginx caching a page it proxies from itself (vulhub's configuration), for
`apps.nginx-range` (CVE-2017-7529): two suffix ranges whose sum wraps
read before the cached body, into the cache file's header.

| Port | nginx | Expected |
|---|---|---|
| 9321 | 1.13.2 (vulhub's image) | `app.nginx.cve-2017-7529` (`KEY: http://127.0.0.1:8081/`) |
| 9322 | 1.13.3 (the official image) | nothing; its version rules the check out |

```sh
docker compose -f test/labs/nginx-range/compose.yaml up -d
python3 test/labs/nginx-range/validate.py
docker compose -f test/labs/nginx-range/compose.yaml down
```

The check runs only on pages whose headers show a cache hit (this lab's
`X-Proxy-Cache`, or `X-Cache` and the like): on a response not from the
cache, the same ranges read nginx's memory instead. It keeps only the
`KEY:` line, not the response body.
