# Apache Shiro lab

A minimal Spring Boot app whose `/admin/**` pages Apache Shiro guards
(`authc`: sign in first, redirecting to `/login`), built with Shiro 1.5.1
and 1.5.2, for `apps.shiro-bypass` (CVE-2020-1957); and vulhub's Shiro
1.0.0 app (CVE-2010-3863).

| Port | Shiro | Expected |
|---|---|---|
| 9951 | 1.5.1 | `app.shiro.cve-2020-1957`: `/admin/settings` served as `/yawast/..;/admin/settings` (and `/;/admin/settings`) |
| 9952 | 1.5.2 | nothing: both redirect to `/login` |
| 9953 | 1.0.0 (vulhub's image) | `app.shiro.cve-2010-3863`: `/admin` served as `/./admin` (and not CVE-2020-1957, though `/yawast/..;` works too: the older flaw is tried first) |

```sh
docker compose -f test/labs/shiro/compose.yaml up -d --build   # Maven builds take a few minutes
python3 test/labs/shiro/validate.py
docker compose -f test/labs/shiro/compose.yaml down
```

The check takes the pages the crawl saw redirected to sign in (the home
page links `/admin/settings`; vulhub's 1.0.0 app links nothing, so its
scan starts at `/admin`) and asks for them with the prefixes. GET
requests only.

## Generic checks

`http.forbidden-bypass` finds both too, on the same pages: a page that
redirects to sign in counts as refused, and it asks for it after `/yw/..;`
(1.5.1) and after `/.` (1.0.0). `validate.py` expects both findings.
