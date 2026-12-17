# Apache Shiro lab

A minimal Spring Boot app whose `/admin/**` pages Apache Shiro guards
(`authc`: sign in first, redirecting to `/login`), built with Shiro 1.5.1
and 1.5.2, for `apps.shiro-bypass` (CVE-2020-1957).

| Port | Shiro | Expected |
|---|---|---|
| 9951 | 1.5.1 | `app.shiro.cve-2020-1957`: `/admin/settings` served as `/yawast/..;/admin/settings` (and `/;/admin/settings`) |
| 9952 | 1.5.2 | nothing: both redirect to `/login` |

```sh
docker compose -f test/labs/shiro/compose.yaml up -d --build   # Maven builds take a few minutes
python3 test/labs/shiro/validate.py
docker compose -f test/labs/shiro/compose.yaml down
```

The check takes the pages the crawl saw redirected to sign in (the home
page links `/admin/settings`) and asks for them with the prefixes. GET
requests only.
