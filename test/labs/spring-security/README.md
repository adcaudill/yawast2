# Spring Security lab

vulhub's Spring Security demo for `http.forbidden-bypass`
(CVE-2022-22978): `regexMatchers("/admin/.*")` guards `/admin/*`, and the
regex's `.` doesn't match a line break, so `/admin/index%0a` isn't
guarded.

| Port | Spring Security | Expected |
|---|---|---|
| 9311 | 5.6.3 | `http.forbidden.bypass` on `/admin/index`, by an encoded line feed |
| 9312 | 5.6.4 | nothing |

Both are built from `app/` (vulhub's demo, MIT). Its controller is
changed from vulhub's: vulhub answers every `/admin/*` with the admin
page, so the check's control (a page that doesn't exist, the same way)
got it too and rightly stood down; here, as in an application, only
`/admin/index` exists (its name trimmed), and others are 404.

```sh
docker compose -f test/labs/spring-security/compose.yaml up -d --build
python3 test/labs/spring-security/validate.py
docker compose -f test/labs/spring-security/compose.yaml down
```
